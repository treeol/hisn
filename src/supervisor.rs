//! The supervisor: owns one session (DESIGN §2, §9, §10, §11).
//!
//! **Needs user namespaces; cannot run in the Wakil build sandbox.** Pure
//! pieces (R5 decision, holder logic, request routing helpers) are unit
//! tested; the rest is covered by the host leak tests.
//!
//! Sequence (single-threaded until the control thread starts):
//! 1. checks, policy resolution, R1b alias scan, session dir;
//! 2. `unshare(NEWUSER|NEWNS)` → userns S (own copy of the mount tree);
//! 3. `clone(NEWUSER|NEWNS|NEWPID|NEWIPC|NEWUTS[|NEWNET])` → init;
//! 4. open `/proc/<init>/ns/{user,pid,mnt}`, send GO, wait for READY;
//! 5. fork the persistent grant helper (still single-threaded);
//! 6. start the control thread, apply initial grants, send START;
//! 7. relay stdio / pty, wait for init, clean up (ns fds first).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::alias;
use crate::authz;
use crate::cli::{RunArgs, parse_grant_spec};
use crate::control::{self, ConnId, Handler, Mode, Request, err, ok};
use crate::env as senv;
use crate::exec::{self, ExecClient, ExecContext, ExecRules, NsFds};
use crate::execlog;
use crate::gitreport;
use crate::grant::{self, Grant, GrantTable, HelperClient, Holder, HolderKind, Rules};
use crate::init::{self, InitConfig, MSG_ERROR, MSG_GO, MSG_READY, MSG_START};
use crate::journal::{Journal, JournalClient, cap_argv, journal_files};
use crate::landlock;
use crate::mounts::{self, HostFacts};
use crate::policy::{Network, Overrides, Policy, ResolvedPolicy, is_valid_session_id};
use crate::profile::{self, Profile as ProfileDoc};
use crate::services::{self, ServiceHandle};
use crate::session::{self, Audit, SessionDir};
use crate::sessionmeta;
use crate::workspace::{self, WorkspaceRef, workspace_id_for, workspace_name_for};
use crate::{seccomp, sig, sys};

/// The journal identity for `client`: when a credential authenticated a
/// seat, the server-set seat/role (ADR 0021); otherwise the 0.5.0 shape.
fn journal_client(client: &authz::ClientRecord) -> JournalClient {
    match (&client.seat, &client.seat_role) {
        (Some(seat), Some(role)) => JournalClient::seat(
            client.uid,
            seat.clone(),
            role.as_str().to_owned(),
            client.req_id.clone(),
        ),
        _ => JournalClient::plain(
            client.uid,
            client.label.clone(),
            client.label_source.clone(),
            client.req_id.clone(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn log_client_record(
    audit: &Audit,
    journal: &Journal,
    op: &str,
    stage: &str,
    path: Option<&str>,
    mode: Option<&str>,
    result: Option<&str>,
    client: &authz::ClientRecord,
    allowed: bool,
) {
    let mut entry = Audit::entry(op, stage, path, mode, result, client.pid);
    if let Some(o) = entry.as_object_mut() {
        // ADR 0021: for a credentialed client the label is the seat name;
        // grants.jsonl gets no new field (rule 4).
        let (label, label_source) = match &client.seat {
            Some(seat) => (seat.clone(), "seat".to_string()),
            None => (client.label.clone(), client.label_source.clone()),
        };
        o.insert(
            "client".into(),
            json!({
                "uid": client.uid,
                "label": label,
                "label_source": label_source,
                "req_id": client.req_id,
            }),
        );
        o.insert("seq".into(), json!(client.seq));
        o.insert("authz".into(), json!({ "allow": allowed }));
    }
    let _ = audit.log(entry.clone());
    // Mirror into the journal: identical information, journal shape. The
    // kind is `<op>/<stage>`. A journal failure neither fails the op nor
    // stops the audit (rule 5); `append` counts it.
    let _ = journal.append(
        &format!("{op}/{stage}"),
        Some(journal_client(client)),
        entry,
    );
}

/// Which exec an `exec/exit` record is about (0.6.3).
#[derive(Debug, Clone)]
struct ExecIdent {
    exec_id: u64,
    pid: i32,
    attach: bool,
    /// 0.6.4: set only for a detached exec; a plain exec's record keeps the
    /// v0.6.3 shape exactly.
    detached: Option<DetachedIdent>,
}

/// The extra `exec/exit` fields of a detached exec (plan 2.9).
#[derive(Debug, Clone)]
struct DetachedIdent {
    incarnation: String,
    seat: Option<String>,
    cause: &'static str,
}

fn journal_exec_exit_record(
    journal: &Journal,
    client: &authz::ClientRecord,
    exit: Option<&exec::Exit>,
    cancelled: bool,
    lost: bool,
    duration_ms: u128,
    ident: Option<ExecIdent>,
) {
    let mut data = exit_record_data(client, exit, cancelled, lost, duration_ms);
    if let Some(i) = ident {
        data["exec_id"] = json!(format!("e-{}", i.exec_id));
        data["pid"] = json!(i.pid);
        data["attach"] = json!(i.attach);
        if let Some(d) = &i.detached {
            data["incarnation"] = json!(d.incarnation);
            data["seat"] = json!(d.seat);
            data["cause"] = json!(d.cause);
        }
    }
    let _ = journal.append("exec/exit", Some(journal_client(client)), data);
}

fn journal_exec_request_record(
    journal: &Journal,
    client: &authz::ClientRecord,
    op: &str,
    argv_json: &Value,
    cwd: Option<&str>,
    detach: bool,
) {
    let mut data = json!({
        "op": op,
        "stage": "request",
        "argv": argv_json["argv"],
        "argv_truncated": argv_json["argv_truncated"],
        "argv_count": argv_json["argv_count"],
        "argv_bytes": argv_json["argv_bytes"],
    });
    if let Some(cwd) = cwd {
        data["cwd"] = json!(cwd);
    }
    // 0.6.5 (plan 2.9 leftover): a detached exec journals `detach: true`.
    // A plain exec's record keeps the v0.6.3 shape exactly (compat).
    if detach {
        data["detach"] = json!(true);
    }
    data["seq"] = json!(client.seq);
    data["authz"] = json!({ "allow": true });
    let _ = journal.append(&format!("{op}/request"), Some(journal_client(client)), data);
}

// ---------------------------------------------------------------- R5 decision

/// Why a control-socket peer was refused (never shown to the peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refuse {
    WrongUid { peer: u32, ours: u32 },
    InSandboxPidns,
    Unknown(String),
}

/// The `exec/exit` data for one finished exec (item 2): the exit code or
/// the terminating signal, whether it was cancelled or lost, and the
/// duration in milliseconds. `lost` (no exit known) carries neither an
/// exit code nor a signal. Extracted as a free function so the exact data
/// shape is unit-testable without a supervisor.
fn exit_record_data(
    client: &authz::ClientRecord,
    exit: Option<&exec::Exit>,
    cancelled: bool,
    lost: bool,
    duration_ms: u128,
) -> Value {
    let mut data = json!({
        "op": "exec",
        "stage": "exit",
        "duration_ms": duration_ms,
        "cancelled": cancelled,
        "lost": lost,
        "seq": client.seq,
        "authz": { "allow": true },
    });
    match exit {
        Some(exec::Exit::Code(c)) => {
            data["exit_code"] = json!(c);
        }
        Some(exec::Exit::Signal(n)) => {
            data["signal"] = json!(n);
            data["signal_name"] = json!(control::signal_name(*n));
        }
        None => {}
    }
    data
}

/// Decide from facts, failing closed on anything missing.
///
/// Membership of the sandbox pid namespace is decided by `peer_in_tree` (the
/// peer descends from the sandbox init, via world-readable `status` files).
/// `peer_pidns`/`sandbox_pidns` (`/proc/<pid>/ns/pid` inodes) are an extra
/// positive check when readable. The supervisor lives in a child user
/// namespace, so for a host peer the ns link is *expectedly* unreadable
/// (`cap_ptrace_access_check`); that alone is not a refusal, but an
/// undecidable `peer_in_tree` is.
pub fn authorize_peer(
    peer_uid: u32,
    our_uid: u32,
    peer_pidns: io::Result<u64>,
    sandbox_pidns: u64,
    peer_in_tree: io::Result<bool>,
    peer_alive: bool,
) -> Result<(), Refuse> {
    if peer_uid != our_uid {
        return Err(Refuse::WrongUid {
            peer: peer_uid,
            ours: our_uid,
        });
    }
    if !peer_alive {
        return Err(Refuse::Unknown("peer process already gone".into()));
    }
    if matches!(peer_pidns, Ok(ino) if ino == sandbox_pidns) {
        return Err(Refuse::InSandboxPidns);
    }
    match peer_in_tree {
        Ok(true) => Err(Refuse::InSandboxPidns),
        Ok(false) => Ok(()),
        Err(e) => Err(Refuse::Unknown(format!(
            "cannot establish peer ancestry: {e}"
        ))),
    }
}

/// Aggregate the scan results of one revoke into the response fields.
pub fn holders_json(holders: &BTreeSet<Holder>) -> Value {
    Value::Array(
        holders
            .iter()
            .map(|h| json!({ "pid": h.pid, "kind": h.kind.as_str() }))
            .collect(),
    )
}

/// Check the `expose` path for a forward (R1, R2, R3). The expose path must
/// not be `/`, `/proc`, `/sys`, `/dev`, or inside the runtime root; and must
/// not overlap a mask or static mount (same rules as a grant target).
fn check_forbidden_expose(path: &Path, runtime_roots: &[PathBuf]) -> Result<()> {
    use crate::policy::check_forbidden;
    check_forbidden(path, runtime_roots).map_err(|e| anyhow!("expose: {e}"))?;
    Ok(())
}

// ------------------------------------------------------------------- state

struct Held {
    mount_root: OwnedFd,
}

/// One `exec_seats` entry (0.6.7): the exec's seat (itself `None` for a
/// client without a seat) and its exec id.
#[derive(Debug, Clone)]
pub struct ExecSeat {
    pub seat: Option<String>,
    pub exec_id: String,
}

/// Turnstile-protected spawn gate providing starvation-free acquisition for writers.
#[derive(Debug, Default)]
pub struct SpawnGate {
    turnstile: Mutex<()>,
    gate: RwLock<()>,
}

impl SpawnGate {
    pub fn new() -> Self {
        Self {
            turnstile: Mutex::new(()),
            gate: RwLock::new(()),
        }
    }

    pub fn enter_read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        let _turn = self.turnstile.lock().unwrap_or_else(|e| e.into_inner());
        self.gate.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn enter_write(
        &self,
    ) -> (
        std::sync::MutexGuard<'_, ()>,
        std::sync::RwLockWriteGuard<'_, ()>,
    ) {
        let turn = self.turnstile.lock().unwrap_or_else(|e| e.into_inner());
        let gate = self.gate.write().unwrap_or_else(|e| e.into_inner());
        (turn, gate)
    }
}

pub struct Shared {
    uid: u32,
    init_pid: i32,
    sandbox_pidns: u64,
    resolved_toml: String,
    /// Risk labels for this session (DESIGN §16), for `inspect --json`.
    risk: Vec<profile::RiskEntry>,
    rules: Rules,
    table: Mutex<GrantTable>,
    held: Mutex<std::collections::BTreeMap<PathBuf, Held>>,
    helper: Mutex<HelperClient>,
    audit: Audit,
    /// 0.5.0 (B2–B3): the workspace journal writer for this session, and the
    /// git snapshot taken at start (for the stop-time `git-change` diff).
    journal: Journal,
    /// The directory of the workspace (for `ls --json`'s journal count and the
    /// journal-failure field; also where the journal lives).
    workspace_dir: std::path::PathBuf,
    /// The workspace reference (`session.json`'s `workspace` field).
    workspace: WorkspaceRef,
    /// The git snapshot taken at session start (before the sandbox runs), so
    /// the stop-time diff sees only what changed during this session.
    git_before: gitreport::Snapshot,
    /// Serialises grant/revoke so audit order = execution order.
    op_lock: Mutex<()>,
    // ---- exec (DESIGN §14)
    exec: ExecClient,
    exec_rules: ExecRules,
    /// Spawns hold it shared until the program is inside init's tree; a hard
    /// revoke takes it exclusively before sweeping (DESIGN §14.6, D22).
    spawn_gate: SpawnGate,
    /// One table for every live exec, keyed by `exec_id` (0.4.3: folded
    /// from the former `live`/`execs`/`exec_info`/`used_pids`/
    /// `recycled_pids` maps, whose five collections duplicated the same
    /// registration). Lock order, documented: `lease_lock` (via `admit`)
    /// then this table's lock; the table is the only lock taken for exec
    /// bookkeeping, so there is no cross-map ordering to get wrong.
    exec_table: Mutex<ExecTable>,
    /// Monotonic exec_id counter (never reused within a session).
    next_exec_id: std::sync::atomic::AtomicU64,
    /// Monotonic request sequence number, supervisor-assigned (0.4.0 step 3).
    seq: std::sync::atomic::AtomicU64,
    /// 0.4.1 R2: the live control connections (the client count and the
    /// `clients[]` records). The idle timer treats a non-empty registry as
    /// activity. Keyed by [`ConnId`]; see [`ConnRegistry`].
    conns: Mutex<ConnRegistry>,
    /// In-sandbox services (DESIGN §19): name → state for `ls --json`.
    services: Mutex<std::collections::BTreeMap<String, ServiceState>>,
    /// The session directory on the host (for `session.json` member writes).
    session_dir: std::path::PathBuf,
    /// F5: serialises all `session.json` rewrites (record_member, touch_lease).
    session_json_lock: Mutex<()>,
    /// F5: the idle timeout for this session (None = never, no lease writes).
    idle_timeout_s: Option<u64>,
    /// F8: last `last_seen` timestamp per (uid, label) pair, for the 60 s
    /// rate limit. Keyed by "{uid}:{label}".
    members_lock: Mutex<std::collections::BTreeMap<String, String>>,
    /// F8: last `last_activity` timestamp for the lease (10 s rate limit).
    lease_lock: Mutex<()>,
    /// F8: the last touch timestamp (for the 10 s lease rate limit).
    lease_last_touch: Mutex<Option<String>>,
    /// F2 fix: in-memory last activity seconds (updated on every authorized
    /// request, not rate-limited). The idle timer reads this instead of
    /// the persisted lease value, which is throttled to 10 s writes.
    last_activity_secs: std::sync::atomic::AtomicI64,
    /// 0.5.1 (ADR 0021): the workspace seat set, reloaded from `seats.json`
    /// before each authorization decision when the store's stamp changed.
    seat_cache: Mutex<crate::seats::SeatCache>,
    /// 0.6.1: exec pid → seat, for the exec-tree connect engine. Filled in
    /// `do_exec` (and for in-sandbox services, with `None`); read by the
    /// engine when a notification arrives. Lookups are exact and bounded
    /// (one entry per live exec plus one per service); a miss means the
    /// program is not a known exec of this session, so seat stays null.
    /// 0.6.7: the value also carries the exec id (`e-<n>`) so the ssh
    /// proxy's sign path can stamp it; the engine reads only the seat.
    exec_seats: Mutex<std::collections::BTreeMap<i32, Option<ExecSeat>>>,
    /// 0.6.4: this supervisor's incarnation id; a detached exec is
    /// `(incarnation, exec_id)`.
    incarnation: String,
    /// UTC Unix timestamp (seconds) when this supervisor started, for
    /// `sessioninfo` uptime reporting.
    started_epoch_s: u64,
    /// 0.6.4: live detached execs and the session `stopping` flag.
    detached: execlog::Registry,
    /// 0.6.4: the 32-detached-exec limit.
    detach_slots: Arc<execlog::Slots>,
    /// `detached_execs_ended` of the stop sequence (it may run before init is
    /// signalled and again after it is gone; the list is kept across both).
    stop_ended: Mutex<Vec<Value>>,
    /// 0.7.0 Gate B2: whether the first exec has already
    /// reported its placement path (used to append a single
    /// truthful correction to `limits/applied`).
    spawn_path_seen: std::sync::atomic::AtomicBool,
    /// 0.7.0 Block 3 (plan §4): execs that left the exec table
    /// in the last few seconds, `(instant, "e-<n>")`. The OOM
    /// victim is removed from the table when its exit is
    /// processed — tens of ms after the kernel's kill, i.e.
    /// *before* the 100 ms watcher's next tick often sees the
    /// `oom_kill` increase. Counting only the table would call
    /// the single-tree victim "unattributed" (exactly the case
    /// the §4 rule exists to blame). Entries older than 5 s are
    /// dropped; the buffer is capped at 64 entries.
    recent_exits: Mutex<Vec<(std::time::Instant, u64)>>,
}

impl Shared {
    /// 0.7.0 Gate B2: true the first time a spawned exec's
    /// placement path is inspected, false afterwards.
    /// Gate B2 (second round): previously this re-read
    /// limits.json from disk on EVERY exec (and a non-limits
    /// session consumed the one-shot flag only... actually it
    /// never consumed it for non-limits, but a limits session
    /// paid a disk read + JSON parse per exec). Now the atomic
    /// is checked first and limits.json is read at most once
    /// (only the caller that wins the atomic does).
    fn spawn_path_first_done(&self) -> bool {
        if self
            .spawn_path_seen
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return false;
        }
        if self
            .spawn_path_seen
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return false;
        }
        // First spawn of this supervisor: is this a limits
        // session? Only then may a correction be appended.
        crate::limits::read_limits_file(&self.session_dir).is_some()
    }
}

/// 0.4.1 R2: the live control connections. The client count and the per-
/// connection records are one map, so the count cannot drift from the records:
/// `connected()` is the map's length. Keyed by [`ConnId`] (never reused), so a
/// disconnect removes exactly the record its connect added.
#[derive(Default)]
struct ConnRegistry {
    clients: std::collections::BTreeMap<ConnId, ClientInfo>,
}

impl ConnRegistry {
    /// A connection sent its first request line: it is a client from now on.
    /// Returns `false` (and changes nothing) if it was already registered.
    fn connect(&mut self, id: ConnId, info: ClientInfo) -> bool {
        if self.clients.contains_key(&id) {
            return false;
        }
        self.clients.insert(id, info);
        true
    }

    /// The connection closed. Returns `true` if it was registered (exactly
    /// one disconnect per connect; a second is a no-op).
    fn disconnect(&mut self, id: ConnId) -> bool {
        self.clients.remove(&id).is_some()
    }

    /// Refine a registered connection's record with its request's identity.
    fn update(&mut self, id: ConnId, label: &str, label_source: &str, uid: u32, pid: Option<i32>) {
        if let Some(ci) = self.clients.get_mut(&id) {
            ci.uid = uid;
            ci.pid = pid;
            ci.label = label.to_owned();
            ci.label_source = label_source.to_owned();
        }
    }

    /// Number of connected clients.
    fn connected(&self) -> usize {
        self.clients.len()
    }
}

/// 0.4.1 step 3: a live control connection's client record, for `ls --json`
/// `clients[]`.
#[derive(Clone)]
struct ClientInfo {
    uid: u32,
    pid: Option<i32>,
    label: String,
    label_source: String,
    connected_since: String,
}

fn epoch_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 0.4.1 step 3: a live exec, for `ls --json` `execs[]`.
#[derive(Clone)]
struct ExecInfo {
    pid: i32,
    argv0: String,
    tty: bool,
    attach: bool,
    started_epoch_s: u64,
    /// 0.6.4: `Some` for a detached exec (its `ls --json` entry gains
    /// `detached`, `incarnation`, `state`, `seat`).
    detached: Option<DetachedInfo>,
}

#[derive(Clone)]
struct DetachedInfo {
    seat: Option<String>,
}

/// One `execs[]` entry of `sessioninfo` / `ls --json`. A plain exec keeps
/// its v0.6.3 keys exactly; a detached one adds `detached`, `incarnation`,
/// `state` and `seat` (additive).
fn exec_info_json(id: u64, e: &ExecInfo, incarnation: &str, now_epoch_s: u64) -> Value {
    let mut v = json!({
        "exec_id": format!("e-{id}"),
        "pid": e.pid,
        "argv0": e.argv0,
        "tty": e.tty,
        "attach": e.attach,
    });
    if let Some(d) = &e.detached {
        v["detached"] = json!(true);
        v["incarnation"] = json!(incarnation);
        v["state"] = json!("running");
        v["seat"] = json!(d.seat);
        v["started_epoch_s"] = json!(e.started_epoch_s);
        v["age_s"] = json!(now_epoch_s.saturating_sub(e.started_epoch_s));
    }
    v
}

fn oldest_exec_age_s<'a>(
    execs: impl Iterator<Item = &'a ExecInfo>,
    now_epoch_s: u64,
) -> Option<u64> {
    execs
        .map(|e| e.started_epoch_s)
        .min()
        .map(|s| now_epoch_s.saturating_sub(s))
}

/// The authorization target of an `execsignal` (plan 7 B11): the seat of a
/// live detached exec of the *live* incarnation, else `None`. Pure over the
/// registry; unit-tested.
fn exec_target_of(
    reg: &execlog::Registry,
    live_incarnation: &str,
    exec_id: &str,
    incarnation: Option<&str>,
) -> Option<authz::ExecTarget> {
    if incarnation.is_some_and(|i| i != live_incarnation) {
        return None;
    }
    let e = reg.get(execlog::parse_exec_id(exec_id)?)?;
    Some(authz::ExecTarget {
        seat: e.seat.clone(),
    })
}

/// The legacy `signal` operation refuses a detached exec (B1): `Some(message)`
/// when `exec_id` / `pid` names one. Pure over the table; unit-tested.
fn legacy_signal_refusal(
    table: &ExecTable,
    exec_id: Option<u64>,
    pid: Option<i32>,
) -> Option<String> {
    if let Some(id) = exec_id {
        return table
            .is_detached(id)
            .then(|| format!("e-{id} is a detached exec; use exec-signal"));
    }
    pid.filter(|p| table.pid_is_detached(*p))
        .map(|p| format!("pid {p} is a detached exec; use exec-signal"))
}

/// Deliver `sig` through the status socket of a live exec (`K <n>`).
fn table_signal(table: &ExecTable, exec_id: u64, sig: i32) -> bool {
    table
        .by_id(exec_id)
        .is_some_and(|h| sys::send_all(h.as_raw_fd(), exec::format_kill(sig).as_bytes()).is_ok())
}

/// How a started exec relates to a client (0.6.4).
enum ExecMode<'a> {
    /// The classic exec: the client's connection and its stdio fds.
    Client(&'a UnixStream),
    /// No client: supervisor-built stdio, a waiter thread, output files.
    Detached,
}

struct DetachedPaths {
    state: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
}

/// What `detached_stdio` hands to the start of a detached exec.
struct DetachedParts {
    exec_id: u64,
    paths: DetachedPaths,
    stdout: Arc<execlog::Stream>,
    stderr: Arc<execlog::Stream>,
}

impl DetachedParts {
    /// A failed spawn leaves no files behind.
    fn remove_files(&self) {
        let _ = fs::remove_file(&self.paths.stdout);
        let _ = fs::remove_file(&self.paths.stderr);
        let _ = fs::remove_file(&self.paths.state);
        let _ = self.exec_id;
    }
}

struct DetachedStart {
    sp: exec::Spawned,
    parts: DetachedParts,
    slot: execlog::SlotGuard,
    client: authz::ClientRecord,
    argv0: String,
    ident: ExecIdent,
    drive_started: std::time::Instant,
}

struct DetachedWaiter {
    status: OwnedFd,
    pending: exec::Lines,
    entry: Arc<execlog::DetachedExec>,
    client: authz::ClientRecord,
    argv0: String,
    ident: ExecIdent,
    drive_started: std::time::Instant,
    _slot: execlog::SlotGuard,
}

/// One live exec, held in [`ExecTable`]: the `ls --json` info, the pid, and
/// the two dup'd status-fd handles (one for `signal` by `exec_id`, one for
/// `signal` by pid — the same dup the old `execs`/`live` pair made). The
/// handles are `None` when a status dup failed at registration (EMFILE):
/// the exec is still listed, but not signal-able (the old `if let Ok(dup)`
/// skip, without a panic).
struct ExecEntry {
    info: ExecInfo,
    status_by_id: Option<OwnedFd>,
    status_by_pid: Option<OwnedFd>,
}

/// All live execs of a session, keyed by `exec_id`, plus the pid-reuse
/// history (0.4.3: one table; before, five collections tracked the same
/// exec and could disagree).
///
/// Pid-recycling semantics are unchanged: a pid ever used is remembered
/// (`used_pids`); a pid handed to a later exec is `recycled` and `signal`
/// by that pid is rejected. Entries are removed when the exec finishes;
/// the used/recycled history is not.
#[derive(Default)]
struct ExecTable {
    live: std::collections::BTreeMap<u64, ExecEntry>,
    used_pids: std::collections::BTreeSet<i32>,
    recycled_pids: std::collections::BTreeSet<i32>,
}

impl ExecTable {
    fn insert_info(&mut self, exec_id: u64, info: ExecInfo) {
        let pid = info.pid;
        if self.used_pids.contains(&pid) {
            self.recycled_pids.insert(pid);
        }
        self.used_pids.insert(pid);
        self.live.insert(
            exec_id,
            ExecEntry {
                info,
                status_by_id: None,
                status_by_pid: None,
            },
        );
    }

    fn set_status(&mut self, exec_id: u64, by_id: OwnedFd, by_pid: OwnedFd) {
        if let Some(e) = self.live.get_mut(&exec_id) {
            e.status_by_id = Some(by_id);
            e.status_by_pid = Some(by_pid);
        }
    }

    fn remove(&mut self, exec_id: u64) {
        self.live.remove(&exec_id);
    }

    fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    fn by_id(&self, exec_id: u64) -> Option<&OwnedFd> {
        self.live
            .get(&exec_id)
            .and_then(|e| e.status_by_id.as_ref())
    }

    /// Signal-by-pid lookup: `None` if the pid is recycled (reject with the
    /// recycled error) or not live. Returns the status handle.
    fn by_pid(&self, pid: i32) -> Option<&OwnedFd> {
        if self.recycled_pids.contains(&pid) {
            return None;
        }
        self.live
            .values()
            .find(|e| e.info.pid == pid)
            .and_then(|e| e.status_by_pid.as_ref())
    }

    /// Is `exec_id` a live detached exec? (Legacy `signal` refuses it, B1.)
    fn is_detached(&self, exec_id: u64) -> bool {
        self.live
            .get(&exec_id)
            .is_some_and(|e| e.info.detached.is_some())
    }

    fn pid_is_detached(&self, pid: i32) -> bool {
        self.live
            .values()
            .any(|e| e.info.pid == pid && e.info.detached.is_some())
    }

    fn is_recycled(&self, pid: i32) -> bool {
        self.recycled_pids.contains(&pid)
    }

    fn infos(&self) -> impl Iterator<Item = (u64, &ExecInfo)> {
        self.live.iter().map(|(id, e)| (*id, &e.info))
    }
}

/// The state of an in-sandbox service for `ls --json` (DESIGN §19).
pub struct ServiceState {
    pub name: String,
    pub pid: i32,
    pub socket: Option<String>,
    pub state: &'static str, // "starting" | "ready" | "exited"
    pub exit: Option<i32>,
    /// The status socket to the service's monitor `W`, used to detect exit.
    pub status: OwnedFd,
}

impl Shared {
    /// The exec helper client (used by `services` to spawn in-sandbox
    /// services).
    pub fn exec(&self) -> &ExecClient {
        &self.exec
    }

    /// The spawn gate (used by `services`).
    pub fn spawn_gate(&self) -> &SpawnGate {
        &self.spawn_gate
    }

    /// The in-sandbox service states (used by `services`).
    pub fn services(&self) -> &Mutex<std::collections::BTreeMap<String, ServiceState>> {
        &self.services
    }

    /// 0.5.1 (ADR 0021, decision J): the workspace seat set, reloaded from
    /// `seats.json` (one `stat(2)` per decision; a reload only when the
    /// stamp changed) so a `seat set-role` or `seat revoke` takes effect in
    /// a running session without a restart.
    fn seat_set(&self) -> Vec<crate::seats::SeatIdentity> {
        let mut cache = self.seat_cache.lock().expect("seat cache");
        cache.refresh(&self.workspace_dir);
        cache
            .as_slice()
            .into_iter()
            .filter(|s| !s.revoked)
            .map(|s| crate::seats::SeatIdentity {
                name: s.name,
                role: s.role,
            })
            .collect()
    }

    /// Check a presented credential against the store (decision F).
    fn verify_credential(&self, token: &str) -> authz::Credential {
        match crate::seats::verify(&self.workspace_dir, token) {
            crate::seats::SeatVerdict::Found(id) => authz::Credential::Authenticated {
                name: id.name,
                role: id.role,
            },
            crate::seats::SeatVerdict::Revoked => {
                authz::Credential::Rejected(authz::CredentialFailure::Revoked)
            }
            crate::seats::SeatVerdict::Expired => {
                authz::Credential::Rejected(authz::CredentialFailure::Expired)
            }
            crate::seats::SeatVerdict::Unknown => {
                authz::Credential::Rejected(authz::CredentialFailure::Unknown)
            }
        }
    }

    fn session_auth(&self) -> authz::SessionAuth {
        authz::SessionAuth {
            owner_uid: self.uid,
            seats: self.seat_set(),
        }
    }

    /// 0.6.7: attribute one ssh-proxy client (the `SO_PEERCRED` pid) to
    /// `(Attribution, role)`. Same ancestry walk as the connect engine
    /// (`notif::resolve_seat`'s `/proc` rules): the sandbox pid namespace
    /// is at `NSpid` depth = supervisor depth + 1. Deny by default:
    /// orphan/reparented/over-deep/unreadable → unattributed (the proxy
    /// refuses the sign); main command → allowed as owner. The main
    /// command is identified positively: the walk must pass through
    /// init's direct child at the sandbox depth (the process init forked
    /// for `args.command`) — reaching pid 1 alone does NOT count, because
    /// every orphan reparents to pid 1 and an observer could double-fork
    /// into owner. In a `--detach` session there is no main command, so
    /// anything reaching pid 1 is unattributed. The exec lookup yields
    /// `(seat, exec_id)`; the seat's role comes from the seat cache (an
    /// unknown seat rolls to unattributed rather than owner).
    pub(crate) fn attribute_sign_client(
        &self,
        peer_pid: i32,
        pidfd: Option<&std::os::fd::OwnedFd>,
    ) -> (crate::ssh_agent::Attribution, Option<crate::seats::Role>) {
        let result = self.walk_attribution(peer_pid);
        Self::validate_walk_pidfd(pidfd, result)
    }

    fn walk_attribution(
        &self,
        peer_pid: i32,
    ) -> (crate::ssh_agent::Attribution, Option<crate::seats::Role>) {
        use crate::notif::{ProcReader, RealProc};
        let level = RealProc
            .status(unsafe { libc::getpid() })
            .map(|s| s.nspid.len() + 1)
            .unwrap_or(2);
        // Walk to the exec top pid, remembering whether we passed sandbox
        // init (pid 1 at `level`) — the main-command case.
        let exec_lookup = |pid: i32| {
            self.exec_seats
                .lock()
                .expect("exec_seats")
                .get(&pid)
                .cloned()
        };
        let mut pid = match RealProc.status(peer_pid) {
            Some(s) => s.tgid,
            None => {
                return (crate::ssh_agent::Attribution::unattributed(), None);
            }
        };
        let mut seen: Vec<i32> = Vec::new();
        for _ in 0..64 {
            if pid <= 0 || seen.contains(&pid) {
                return (crate::ssh_agent::Attribution::unattributed(), None);
            }
            seen.push(pid);
            let st = match RealProc.status(pid) {
                Some(s) => s,
                None => {
                    return (crate::ssh_agent::Attribution::unattributed(), None);
                }
            };
            let inner = *st.nspid.last().expect("nspid non-empty");
            if st.nspid.len() < level {
                return (crate::ssh_agent::Attribution::unattributed(), None);
            }
            if st.nspid.len() == level {
                // The main command is init's direct child at the sandbox
                // depth. `ppid` here is the host pid; the supervisor's
                // init pid is `self.init_pid` (host view), so a task whose
                // parent is init is exactly the main command. Anything
                // else reaching pid 1 is an orphan that reparented to
                // init — refused, never owner. In a `--detach` session
                // init forks nothing, so no task matches and every
                // pid-1 walk ends unattributed.
                if st.ppid == self.init_pid {
                    return (
                        crate::ssh_agent::Attribution {
                            seat: None,
                            exec_id: None,
                            attributed: true,
                        },
                        Some(crate::seats::Role::Owner),
                    );
                }
                if inner == 1 {
                    // Reached init without passing through the main
                    // command or a known exec: orphan/reparented.
                    return (crate::ssh_agent::Attribution::unattributed(), None);
                }
                if let Some(Some(es)) = exec_lookup(inner) {
                    // The exec is known. A seat names a role (unknown or
                    // revoked seat → refuse, never guess); a seat-less
                    // exec is the owner's (the client was authorized by
                    // uid, and authorize() is the only producer of an
                    // authorized exec), so it signs as owner.
                    match &es.seat {
                        Some(name) => {
                            let mut cache = self.seat_cache.lock().expect("seat cache");
                            cache.refresh(&self.workspace_dir);
                            let role = cache.get(name).filter(|s| !s.revoked).map(|s| s.role);
                            match role {
                                Some(r) => {
                                    return (
                                        crate::ssh_agent::Attribution {
                                            seat: Some(name.clone()),
                                            exec_id: Some(es.exec_id),
                                            attributed: true,
                                        },
                                        Some(r),
                                    );
                                }
                                None => {
                                    return (crate::ssh_agent::Attribution::unattributed(), None);
                                }
                            }
                        }
                        None => {
                            return (
                                crate::ssh_agent::Attribution {
                                    seat: None,
                                    exec_id: Some(es.exec_id),
                                    attributed: true,
                                },
                                Some(crate::seats::Role::Owner),
                            );
                        }
                    }
                }
            }
            pid = st.ppid;
        }
        (crate::ssh_agent::Attribution::unattributed(), None)
    }

    /// After-walk pidfd validation (Block 4, plan §6): run by
    /// `attribute_sign_client` under the protocol below. If a
    /// pidfd was pinned at accept and it is dead after the walk,
    /// the attribution is discarded — the attribution target
    /// exited during the walk and the pid may have been reused
    /// for a different process, whose appearance in `exec_seats`
    /// would otherwise let the dead process's client be blamed
    /// as the new owner. "Dead" includes zombies (`pidfd_alive`
    /// poll-reports), which covers a connector that exits and
    /// leaves a child holding the socket: the pidfd stays pinned
    /// to the dead connector.
    /// `pidfd: None` (kernel < 6.5, `SO_PEERPIDFD` unsupported)
    /// is the documented degraded fallback: the credential walk
    /// alone, exactly as 0.6.7.
    fn validate_walk_pidfd(
        pidfd: Option<&std::os::fd::OwnedFd>,
        result: (crate::ssh_agent::Attribution, Option<crate::seats::Role>),
    ) -> (crate::ssh_agent::Attribution, Option<crate::seats::Role>) {
        match pidfd {
            Some(fd) if !crate::sys::pidfd_alive(std::os::unix::io::AsRawFd::as_raw_fd(fd)) => {
                (crate::ssh_agent::Attribution::unattributed(), None)
            }
            _ => result,
        }
    }

    /// Next request sequence number (supervisor-assigned, never reused).
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Client label for a request whose client did not send one (0.4.0):
    /// `local` for the owner's own uid, `uid:<n>` otherwise. The SSH-derived
    /// `<login>@<ip>` label and `--client` arrive with the attach/SSH step.
    fn client_label(&self, uid: u32) -> String {
        if uid == self.uid {
            "local".into()
        } else {
            format!("uid:{uid}")
        }
    }

    /// Record a request's client in the `session.json` members list
    /// (F8: keyed by (uid, label), 60 s rate limit, serialised through
    /// `session_json_lock`).
    fn record_member(&self, client: &authz::ClientRecord) {
        let now = crate::session::rfc3339_now();
        let key = format!("{}:{}", client.uid, client.label);
        let should_write = {
            let ml = self.members_lock.lock().expect("members lock");
            match ml.get(&key) {
                None => true,
                Some(stored) => {
                    let stored_secs = crate::session::parse_rfc3339_secs(stored).unwrap_or(0);
                    let now_secs = crate::session::parse_rfc3339_secs(&now).unwrap_or(0);
                    now_secs - stored_secs >= 60
                }
            }
        };
        if !should_write {
            return;
        }
        let _lock = self.session_json_lock.lock().expect("session_json lock");
        let _ =
            crate::sessionmeta::record_member(&self.session_dir, client.uid, &client.label, &now);
        let mut ml = self.members_lock.lock().expect("members lock");
        ml.insert(key, now);
    }

    /// 0.4.0 F2: last activity time in epoch seconds (for the idle timer).
    /// F2 fix: reads the in-memory atomic (updated on every request) rather
    /// than the persisted lease value (throttled to 10 s writes).
    pub fn last_activity_secs(&self) -> i64 {
        self.last_activity_secs
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 0.4.0 F2 fix: are there any connected control clients? A connection is
    /// a client from its first complete request line until it closes (a bare
    /// connect is never a client; see `serve_conn`).
    pub fn has_connected_clients(&self) -> bool {
        self.conns.lock().expect("conns").connected() > 0
    }

    /// 0.4.0 F2 fix: are there any running execs? (Any entry in the exec
    /// table, regardless of state — a finished exec is removed immediately.)
    pub fn has_running_execs(&self) -> bool {
        !self.exec_table.lock().expect("exec_table").is_empty()
    }

    /// 0.7.0 Block 3 (plan §4): the live workload-tree names in
    /// `session/` for OOM attribution: `"main"` when the main
    /// command exists (not a `--detach` session), one entry per
    /// running service (the `Shared.services` map), `"e-<n>"` per
    /// live exec in the exec table, PLUS execs that left the
    /// table in the last 5 s (`recent_exits`): an OOM victim is
    /// removed from the table when its exit is processed, tens
    /// of ms after the kernel's kill and usually before the
    /// 100 ms watcher sees the `oom_kill` increase — the victim
    /// must still be counted as the only tree alive at the event.
    /// Order: main → services (sorted) → execs (by id) →
    /// recent exits (most recent first, deduplicated).
    /// live exec in the exec table, PLUS execs that left the
    /// table in the last 5 s (`recent_exits`): an OOM victim is
    /// removed from the table when its exit is processed, tens
    /// of ms after the kernel's kill and usually before the
    /// 100 ms watcher sees the `oom_kill` increase — the victim
    /// must still be counted as the only tree alive at the event.
    /// Order: main → services (sorted) → execs (by id) →
    /// recent exits (most recent first, deduplicated).
    /// Typed: a service named `e-*` is `Service`, never `Exec`.
    pub fn live_workload_trees(&self, has_main_command: bool) -> Vec<crate::limits::WorkloadTree> {
        let mut trees: Vec<crate::limits::WorkloadTree> = Vec::new();
        if has_main_command {
            trees.push(crate::limits::WorkloadTree::Main);
        }
        {
            let svcs = self.services.lock().expect("services");
            let mut names: Vec<String> = svcs
                .values()
                .filter(|s| s.state != "exited")
                .map(|s| s.name.clone())
                .collect();
            names.sort();
            trees.extend(names.into_iter().map(crate::limits::WorkloadTree::Service));
        }
        {
            let table = self.exec_table.lock().expect("exec_table");
            let mut ids: Vec<u64> = table.live.keys().cloned().collect();
            ids.sort_unstable();
            trees.extend(ids.into_iter().map(crate::limits::WorkloadTree::Exec));
        }
        {
            let mut recent = self.recent_exits.lock().expect("recent_exits");
            let now = std::time::Instant::now();
            Self::retain_recent_exits(&mut recent, now, 5);
            // Most recent first.
            for (_, id) in recent.iter().rev() {
                let t = crate::limits::WorkloadTree::Exec(*id);
                if !trees.contains(&t) {
                    trees.push(t);
                }
            }
        }
        trees
    }

    /// Testable core of the recent-exit pruning, shared by
    /// `live_workload_trees` and the unit tests. Never panics on
    /// clock underflow: `saturating_duration_since` keeps
    /// everything when `checked_sub` would underflow (uptime < the
    /// window), and the cutoff pruning only runs when the
    /// subtraction succeeds.
    pub fn retain_recent_exits(
        recent: &mut Vec<(std::time::Instant, u64)>,
        now: std::time::Instant,
        window_secs: u64,
    ) {
        let window = std::time::Duration::from_secs(window_secs);
        recent.retain(|(t, _)| now.saturating_duration_since(*t) <= window);
        if let Some(cutoff) = now.checked_sub(window) {
            recent.retain(|(t, _)| *t >= cutoff);
        }
    }

    /// Record that exec `exec_id` just left the exec table
    /// (0.7.0 Block 3, `recent_exits`). Overlaps the watcher
    /// attribution window (5 s). Bounded: oldest entries are
    /// evicted past 64.
    pub fn note_exec_exit(&self, exec_id: u64) {
        let mut r = self.recent_exits.lock().expect("recent_exits");
        r.push((std::time::Instant::now(), exec_id));
        if r.len() > 64 {
            let excess = r.len() - 64;
            r.drain(..excess);
        }
    }

    /// 0.4.1 step 7: the idle predicate input, read under `lease_lock` so an
    /// admission (a new client or exec) cannot interleave between the reads and
    /// the stop decision. `admit()` takes the same lock, so a request admitted
    /// during the check is seen by it.
    pub fn idle_snapshot(&self) -> (bool, bool, i64) {
        let _g = self.lease_lock.lock().expect("lease lock");
        (
            self.conns.lock().expect("conns").connected() > 0,
            !self.exec_table.lock().expect("exec_table").is_empty(),
            self.last_activity_secs
                .load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// 0.4.1 step 7: admission marker. A client connect or an exec registration
    /// takes `lease_lock`, so it is serialised against an in-progress idle
    /// check: an exec admitted during the check cannot be stopped under it.
    /// Returns the closure's value.
    fn admit<T>(&self, f: impl FnOnce() -> T) -> T {
        let _g = self.lease_lock.lock().expect("lease lock");
        f()
    }

    /// F2 fix: a control client connected: its first complete request line
    /// arrived (not at accept). 0.4.1 step 3: records the connection so
    /// `ls --json` can list live clients. The record is refined when that
    /// request is handled (`handle` calls `update_client` with the real label).
    pub fn connect_client(&self, conn: ConnId) {
        let now = crate::session::rfc3339_now();
        self.admit(|| {
            self.conns.lock().expect("conns").connect(
                conn,
                ClientInfo {
                    uid: self.uid,
                    pid: None,
                    label: "connected".into(),
                    label_source: "none".into(),
                    connected_since: now,
                },
            );
        });
    }

    /// 0.4.1 step 3: refine a connected client's record with the request-built
    /// `ClientRecord` (the label/label_source only arrive with a request line).
    fn update_client(&self, conn: ConnId, client: &authz::ClientRecord) {
        self.conns.lock().expect("conns").update(
            conn,
            &client.label,
            &client.label_source,
            client.uid,
            client.pid,
        );
    }

    /// F2 fix: a control client disconnected (serve_conn thread exited).
    /// The disconnect is the client's last activity: idle time counts from
    /// here, not from its (possibly much earlier) request.
    pub fn disconnect_client(&self, conn: ConnId) {
        // The removal and the activity bump happen under `lease_lock`, the same
        // lock `idle_snapshot` holds while it reads the count and the activity.
        // Without it the idle check could see zero clients and the old
        // timestamp in the gap between the two steps. Lock order matches
        // admission: lease_lock, then conns. A disconnect without a registered
        // connect is a no-op (never a negative count, no activity bump).
        let _g = self.lease_lock.lock().expect("lease lock");
        let removed = self.conns.lock().expect("conns").disconnect(conn);
        if removed && self.idle_timeout_s.is_some() {
            let now = crate::lifecycle::Clock::now_secs(&crate::lifecycle::SystemClock);
            self.last_activity_secs
                .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Update `last_activity` in `session.json` (0.4.0 step 5, F5), rate-limited
    /// to once per 10 s. No-op when `idle_timeout` is unset. All session.json
    /// rewrites go through `session_json_lock`.
    fn touch_lease(&self) {
        if self.idle_timeout_s.is_none() {
            return;
        }
        let now = crate::session::rfc3339_now();
        let now_secs = crate::session::parse_rfc3339_secs(&now).unwrap_or(0);
        // F2 fix: update the in-memory clock on every request (not rate-limited).
        self.last_activity_secs
            .fetch_max(now_secs, std::sync::atomic::Ordering::SeqCst);
        let should_write = {
            let _ll = self.lease_lock.lock().expect("lease lock");
            let stored = self.lease_last_touch.lock().expect("lease ts");
            match &*stored {
                None => true,
                Some(s) => {
                    let stored_secs = crate::session::parse_rfc3339_secs(s).unwrap_or(0);
                    now_secs - stored_secs >= 10
                }
            }
        };
        if !should_write {
            return;
        }
        let _json_lock = self.session_json_lock.lock().expect("session_json lock");
        let _ = crate::sessionmeta::touch_lease(&self.session_dir, &now);
        *self.lease_last_touch.lock().expect("lease ts") = Some(now);
    }

    /// Audit a line that carries the client record and the authz decision.
    /// The same event is mirrored into the workspace journal (same
    /// information, journal shape); a journal failure never fails the
    /// operation (B4) — it is counted and reported.
    #[allow(clippy::too_many_arguments)]
    fn log_client(
        &self,
        op: &str,
        stage: &str,
        path: Option<&str>,
        mode: Option<&str>,
        result: Option<&str>,
        client: &authz::ClientRecord,
        allowed: bool,
    ) {
        log_client_record(
            &self.audit,
            &self.journal,
            op,
            stage,
            path,
            mode,
            result,
            client,
            allowed,
        );
    }

    /// Journal one exec exit (item 2). Carries the same `seq` and `req_id`
    /// as its request (via the `JournalClient`) so the request/result/exit
    /// triple collapses by (session, seq) in readable output. Journal-only:
    /// the audit `exec/result` line is unchanged (rule 4). A journal failure
    /// never fails the exec (rule 5).
    #[allow(clippy::too_many_arguments)]
    fn journal_exec_exit(
        &self,
        client: &authz::ClientRecord,
        exit: Option<&exec::Exit>,
        cancelled: bool,
        lost: bool,
        duration_ms: u128,
        ident: ExecIdent,
    ) {
        journal_exec_exit_record(
            &self.journal,
            client,
            exit,
            cancelled,
            lost,
            duration_ms,
            Some(ident),
        );
    }

    /// Journal one exec request with the argv (capped) and cwd (item 1).
    /// Journal-only: it never touches the audit log. The `seq`/`authz` match
    /// the audit line for the same event (mirrored through `log_client`'s
    /// shape) so a reader can correlate the two; a journal failure never
    /// fails the exec (rule 5).
    fn journal_exec_request(
        &self,
        client: &authz::ClientRecord,
        op: &str,
        argv_json: &Value,
        cwd: Option<&str>,
        detach: bool,
    ) {
        journal_exec_request_record(&self.journal, client, op, argv_json, cwd, detach);
    }

    fn log(
        &self,
        op: &str,
        stage: &str,
        path: Option<&str>,
        mode: Option<&str>,
        result: Option<&str>,
        peer: Option<i32>,
    ) {
        let entry = Audit::entry(op, stage, path, mode, result, peer);
        let _ = self.audit.log(entry.clone());
        // Mirror into the journal (no client: a plain log carries none).
        let _ = self.journal.append(&format!("{op}/{stage}"), None, entry);
    }

    /// Journal one `git-change` record: the diff between the snapshot taken
    /// at start and a fresh snapshot now (Part C). At stop the supervisor
    /// calls this once. Report only: nothing is blocked or reverted.
    fn journal_git_change(&self, cwd: &Path) {
        let after = gitreport::snapshot(cwd);
        let mut data = gitreport::change_record(&self.git_before, &after);
        if let Some(o) = data.as_object_mut() {
            o.insert("cwd".into(), json!(cwd.display().to_string()));
        }
        // A failed git-change write is not the operation, so it is swallowed
        // and counted by `append` (rule 5).
        let _ = self.journal.append("git-change", None, data);
    }

    /// Journal `session/<which>` (B3; best-effort, rule 5) with extra data
    /// fields (0.6.3: the stop
    /// record's cause and status, the `session/signal` record).
    fn journal_session_with(&self, which: &str, extra: Value) {
        let mut data = json!({ "workspace": self.workspace.id });
        if let (Some(d), Some(e)) = (data.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                d.insert(k.clone(), v.clone());
            }
        }
        let _ = self.journal.append(&format!("session/{which}"), None, data);
        // Durability point (journal module docs): on session stop, sync the
        // journal to disk. No sync is paid per record.
        if which == "stop" {
            self.journal.sync();
        }
    }

    /// Sync the journal to disk (durability point — see
    /// `journal_session`). Called after the stop-time `git-change` append,
    /// which happens after `journal_session_with("stop", ..)` and would otherwise
    /// never be synced.
    fn sync_journal(&self) {
        self.journal.sync();
    }

    /// Session start is journaled (B3): the journal outlives the session dir,
    /// so a start/stop trail is queryable after the session is gone. The
    /// single durable start record is written by the standalone journal at
    /// session creation; this method records only the start-time git snapshot
    /// (kept under kind `git-change` so the start snapshot is not a second
    /// session/start).
    fn journal_session_start(&self) {
        let _ = self.journal.append(
            "git-change",
            None,
            json!({ "phase": "start", "snapshot": self.git_before }),
        );
    }

    fn do_grant(
        &self,
        _auth: &authz::Authorized,
        client: &authz::ClientRecord,
        path: &str,
        mode: Mode,
        recursive: bool,
    ) -> Value {
        let _g = self.op_lock.lock().expect("op lock");
        self.log_client(
            "grant",
            "request",
            Some(path),
            Some(mode.as_str()),
            None,
            client,
            true,
        );
        let resp = (|| -> std::result::Result<Value, (String, String)> {
            let p = grant::parse_abs(path).map_err(|r| (r.code.to_owned(), r.message))?;
            let (src, canon) = grant::open_source(&p).map_err(|e| match e.raw_os_error() {
                Some(libc::ENOENT) => {
                    (control::E_NOT_FOUND.into(), format!("{path}: no such path"))
                }
                Some(libc::ELOOP | libc::EXDEV) => (
                    control::E_PATH_FORBIDDEN.into(),
                    format!("{path}: symlinks and escapes are not followed"),
                ),
                _ => (control::E_INTERNAL.into(), format!("{path}: {e}")),
            })?;
            if canon != p {
                return Err((
                    control::E_PATH_FORBIDDEN.into(),
                    format!("{path}: not canonical (resolves to {})", canon.display()),
                ));
            }
            {
                let table = self.table.lock().expect("table");
                grant::check_grant(&self.rules, &table, &canon, mode, recursive)
                    .map_err(|r| (r.code.to_owned(), r.message))?;
            }
            // R1b on the grant source as well (alias of the runtime dir).
            if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
                match alias::check_tree(&mi, &canon, recursive, &self.rules.runtime_roots) {
                    Ok(None) => {}
                    Ok(Some(a)) => {
                        return Err((
                            control::E_PATH_FORBIDDEN.into(),
                            format!("aliases the runtime directory: {a:?}"),
                        ));
                    }
                    Err(e) => return Err((control::E_INTERNAL.into(), e)),
                }
            } else {
                return Err((control::E_INTERNAL.into(), "cannot read mountinfo".into()));
            }
            let tree = grant::prepare_tree(&src, mode, recursive)
                .map_err(|e| (control::E_INTERNAL.into(), format!("open_tree: {e}")))?;
            let (mount_root, id) = self
                .helper
                .lock()
                .expect("helper")
                .grant(&canon, &tree)
                .map_err(|e| (control::E_INTERNAL.into(), format!("attach: {e}")))?;
            self.table.lock().expect("table").insert(Grant {
                path: canon.clone(),
                mode,
                recursive,
                mount_id: id,
                ts: session::rfc3339_now(),
            });
            self.held
                .lock()
                .expect("held")
                .insert(canon.clone(), Held { mount_root });
            Ok(ok(
                json!({ "mount_id": id, "path": canon, "mode": mode.as_str() }),
            ))
        })();
        match resp {
            Ok(v) => {
                self.log_client(
                    "grant",
                    "result",
                    Some(path),
                    Some(mode.as_str()),
                    Some("ok"),
                    client,
                    true,
                );
                v
            }
            Err((code, msg)) => {
                self.log_client(
                    "grant",
                    "result",
                    Some(path),
                    Some(mode.as_str()),
                    Some(&code),
                    client,
                    true,
                );
                err(&code, msg)
            }
        }
    }

    fn do_revoke(
        &self,
        _auth: &authz::Authorized,
        client: &authz::ClientRecord,
        path: &str,
        hard: bool,
        kill_holders: bool,
    ) -> Value {
        let _g = self.op_lock.lock().expect("op lock");
        let _ = client;
        self.log_client("revoke", "request", Some(path), None, None, client, true);
        let resp = (|| -> std::result::Result<Value, (String, String)> {
            let p = grant::parse_abs(path).map_err(|r| (r.code.to_owned(), r.message))?;
            let mount_id = {
                let t = self.table.lock().expect("table");
                grant::require_granted(&t, &p)
                    .map_err(|r| (r.code.to_owned(), r.message))?
                    .mount_id
            };
            // Keep the handle and the table entry until the detach succeeded, so a
            // failed detach can be retried instead of orphaning the grant.
            let detach = {
                let held = self.held.lock().expect("held");
                let h = held.get(&p).ok_or_else(|| {
                    (
                        control::E_INTERNAL.to_owned(),
                        "grant has no mount handle".to_owned(),
                    )
                })?;
                self.helper
                    .lock()
                    .expect("helper")
                    .revoke(&p, &h.mount_root)
            };
            detach.map_err(|e| (control::E_INTERNAL.into(), format!("detach: {e}")))?;
            self.table.lock().expect("table").remove(&p);
            // Dropping the handle releases our reference to the detached mount.
            drop(self.held.lock().expect("held").remove(&p));

            if hard {
                // No spawn may be half-way between "sent to the helper" and
                // "inside init's tree" while we sweep (D22). Poisoning cannot
                // matter: the guarded value is `()`.
                let _gate = self.spawn_gate.enter_write();
                self.kill_all_except_init()
                    .map_err(|e| (control::E_INTERNAL.into(), e))?;
                return Ok(ok(json!({ "guarantee": "hard", "holders": [] })));
            }
            let mut holders = self.scan_holders(mount_id);
            if kill_holders && !holders.is_empty() {
                for h in &holders {
                    if h.kind != HolderKind::Unknown {
                        let _ = sys::kill(h.pid, libc::SIGKILL);
                    }
                }
                thread::sleep(std::time::Duration::from_millis(50));
                holders = self.scan_holders(mount_id);
            }
            // Never claims more than "lookup": queued SCM_RIGHTS fds are unscannable.
            Ok(ok(
                json!({ "guarantee": "lookup", "holders": holders_json(&holders) }),
            ))
        })();
        match resp {
            Ok(v) => {
                self.log_client(
                    "revoke",
                    "result",
                    Some(path),
                    None,
                    Some("ok"),
                    client,
                    true,
                );
                v
            }
            Err((code, msg)) => {
                self.log_client(
                    "revoke",
                    "result",
                    Some(path),
                    None,
                    Some(&code),
                    client,
                    true,
                );
                err(&code, msg)
            }
        }
    }

    /// Forward a host socket inside the sandbox at `expose` (DESIGN §17).
    /// Uses the grant helper to `open_tree` the socket inode and `move_mount`
    /// it at `expose` with `MOUNT_ATTR_RDONLY`. The forward is tracked in
    /// the grant table like a ro grant.
    fn do_forward(&self, socket: &str, expose: &str, name: &str) -> Result<()> {
        self.do_forward_inner(socket, expose, name, false)
    }

    /// `internal`: the source is hisn's own ssh-agent proxy socket, which by
    /// construction lives in the session directory (inside the runtime root).
    /// Only the R1b alias check is skipped, and only after the caller-supplied
    /// path was verified to be exactly that socket (a socket inode, below).
    fn do_forward_inner(
        &self,
        socket: &str,
        expose: &str,
        name: &str,
        internal: bool,
    ) -> Result<()> {
        let _g = self.op_lock.lock().expect("op lock");
        self.log("forward", "start", Some(socket), None, None, None);
        // Canonicalize the socket path: /var/run is a symlink to /run on
        // systemd hosts, and open_source uses RESOLVE_NO_SYMLINKS, so we
        // must resolve the path first. The canonical path is what we
        // validate against (R1–R4); the original string is only for display.
        let canon_path = fs::canonicalize(socket)
            .with_context(|| format!("canonicalizing socket {}", socket))?;
        let p = grant::parse_abs(canon_path.to_str().unwrap_or(socket))
            .map_err(|r| anyhow!("{}: {}", r.code, r.message))?;
        let (src, canon) = grant::open_source(&p).map_err(|e| anyhow!("open source: {e}"))?;
        // canon should now match p (both are symlink-free); if not, the
        // path was further resolved by the kernel and we use the canonical form.
        // Verify the source is a socket inode.
        let meta = fs::symlink_metadata(&canon).map_err(|e| anyhow!("stat: {e}"))?;
        let file_type = meta.file_type();
        if !file_type.is_socket() {
            bail!(
                "E_NOT_SOCKET: {} is not a socket (is {})",
                socket,
                if file_type.is_dir() {
                    "dir"
                } else if file_type.is_file() {
                    "file"
                } else {
                    "other"
                }
            );
        }
        // R1b on the source (skipped only for hisn's own proxy socket).
        if internal {
            // the source must be exactly <session dir>/ssh-agent.sock
            if canon.file_name().and_then(|n| n.to_str()) != Some("ssh-agent.sock") {
                bail!(
                    "internal forward source {} is not the proxy socket",
                    canon.display()
                );
            }
        } else if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
            match alias::check_tree(&mi, &canon, false, &self.rules.runtime_roots) {
                Ok(None) => {}
                Ok(Some(a)) => bail!("{socket} aliases the runtime directory: {a:?}"),
                Err(e) => bail!("R1b: {e}"),
            }
        } else {
            bail!("cannot read mountinfo");
        }
        // Validate the expose path (R1, R2, R3).
        let expose_p =
            grant::parse_abs(expose).map_err(|r| anyhow!("expose: {} : {}", r.code, r.message))?;
        check_forbidden_expose(&expose_p, &self.rules.runtime_roots)?;
        // Prepare the tree: open_tree(OPEN_TREE_CLONE) + mount_setattr(RDONLY).
        let tree =
            grant::prepare_tree(&src, Mode::Ro, false).map_err(|e| anyhow!("prepare_tree: {e}"))?;
        // Send to the grant helper to attach at `expose`.
        let (mount_root, id) = self
            .helper
            .lock()
            .expect("helper")
            .forward(&expose_p, &tree)
            .map_err(|e| anyhow!("attach: {e}"))?;
        // Track in the grant table.
        self.table.lock().expect("table").insert(Grant {
            path: expose_p.clone(),
            mode: Mode::Ro,
            recursive: false,
            mount_id: id,
            ts: session::rfc3339_now(),
        });
        self.held
            .lock()
            .expect("held")
            .insert(expose_p.clone(), Held { mount_root });
        self.log("forward", "result", Some(socket), None, Some("ok"), None);
        tracing::info!("forward: {} -> {} (mount_id={id})", name, expose);
        Ok(())
    }

    /// PIDs (in the supervisor's view) of every process in the sandbox pid
    /// namespace: the sandbox init and all its descendants (orphans reparent
    /// to init, so nothing in the namespace is outside this tree).
    ///
    /// Not done by comparing `/proc/<pid>/ns/pid`: the supervisor lives in a
    /// child user namespace and may not read that link for host processes of
    /// the same user. Fail closed: any unreadable `status` (other than a
    /// process that just exited) makes the enumeration an error, so an
    /// incomplete list is never mistaken for an empty one.
    fn sandbox_pids(&self) -> io::Result<Vec<i32>> {
        sys::descendants_of(self.init_pid)
    }

    /// Hard revoke: kill everything but init, repeat until none are left.
    fn kill_all_except_init(&self) -> std::result::Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let pids: Vec<i32> = self
                .sandbox_pids()
                .map_err(|e| format!("cannot enumerate sandbox processes: {e}"))?
                .into_iter()
                .filter(|p| *p != self.init_pid)
                .collect();
            if pids.is_empty() {
                return Ok(());
            }
            if std::time::Instant::now() > deadline {
                let _ = sys::kill(self.init_pid, libc::SIGKILL);
                return Err("hard revoke timed out; session killed".into());
            }
            for p in pids {
                let _ = sys::kill(p, libc::SIGKILL);
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Soft-revoke scan: who still holds the mount (cwd, root, fds, mappings)?
    /// Anything unreadable is reported as `unknown`, never as clean.
    fn scan_holders(&self, mount_id: u64) -> BTreeSet<Holder> {
        let mut out = BTreeSet::new();
        let pids = match self.sandbox_pids() {
            Ok(p) => p,
            Err(_) => {
                out.insert(Holder {
                    pid: 0,
                    kind: HolderKind::Unknown,
                });
                return out;
            }
        };
        for pid in pids.into_iter().filter(|p| *p != self.init_pid) {
            let unknown = |out: &mut BTreeSet<Holder>| {
                out.insert(Holder {
                    pid,
                    kind: HolderKind::Unknown,
                });
            };
            for (link, kind) in [("cwd", HolderKind::Cwd), ("root", HolderKind::Cwd)] {
                match sys::mnt_id(
                    libc::AT_FDCWD,
                    &sys::cstr_str(&format!("/proc/{pid}/{link}")).expect("no NUL"),
                    0,
                ) {
                    Ok(id) if id == mount_id => {
                        out.insert(Holder { pid, kind });
                    }
                    Ok(_) => {}
                    Err(_) => unknown(&mut out),
                }
            }
            match fs::read_dir(format!("/proc/{pid}/fdinfo")) {
                Ok(rd) => {
                    for fd in rd.flatten() {
                        match fs::read_to_string(fd.path()) {
                            Ok(body) => {
                                match grant::fdinfo_mount_id(&body) {
                                    Some(id) if id == mount_id => {
                                        out.insert(Holder {
                                            pid,
                                            kind: HolderKind::Fd,
                                        });
                                    }
                                    Some(_) => {}
                                    // unparsable: never counted as clean
                                    None => unknown(&mut out),
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {} // fd closed meanwhile
                            Err(_) => unknown(&mut out),
                        }
                    }
                }
                Err(_) => unknown(&mut out),
            }
            // Mappings: /proc/<pid>/map_files/* resolve to the mapped files; a
            // statx of each yields its mount id.
            match fs::read_dir(format!("/proc/{pid}/map_files")) {
                Ok(rd) => {
                    for m in rd.flatten() {
                        let Ok(c) = sys::cstr(&m.path()) else {
                            unknown(&mut out);
                            continue;
                        };
                        match sys::mnt_id(libc::AT_FDCWD, &c, 0) {
                            Ok(id) if id == mount_id => {
                                out.insert(Holder {
                                    pid,
                                    kind: HolderKind::Map,
                                });
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {} // unmapped meanwhile
                            Err(_) => unknown(&mut out),
                        }
                    }
                }
                Err(_) => unknown(&mut out),
            }
        }
        out
    }

    /// `exec`: validate, spawn through the helper, stream the exit status
    /// (DESIGN §14). Writes `{"ok":true,"pid":N}` to `conn` itself and returns
    /// the final `{"exit":…}` line (or an error response).
    ///
    /// 0.6.4: `req.detach` selects the detached mode. Both modes run the same
    /// [`Shared::do_exec_common`], the one place that calls the exec helper
    /// (`exec.spawn`): same sandbox, Landlock domain, network policy and seat
    /// attribution. Only the stdio differs.
    fn do_exec(
        self: &Arc<Self>,
        _auth: &authz::Authorized,
        client: &authz::ClientRecord,
        req: ExecRequest,
        stdio: Vec<OwnedFd>,
        conn: &UnixStream,
    ) -> Value {
        let mode = if req.detach {
            ExecMode::Detached
        } else {
            ExecMode::Client(conn)
        };
        self.do_exec_common(client, req, stdio, mode)
    }

    fn do_exec_common(
        self: &Arc<Self>,
        client: &authz::ClientRecord,
        req: ExecRequest,
        stdio: Vec<OwnedFd>,
        mode: ExecMode<'_>,
    ) -> Value {
        let detached = matches!(mode, ExecMode::Detached);
        let argv0 = req.argv.first().cloned().unwrap_or_default();
        let op = if req.attach { "attach" } else { "exec" };
        self.log_client(op, "request", Some(&argv0), None, None, client, true);
        // Journal-only (rule 4): the exec request record also carries the
        // argv (capped) and the cwd, so the journal can answer "what ran".
        // The audit entry above is byte-identical to 0.4.3 — it never
        // carries argv. No redaction (item 1): the journal can contain
        // whatever a command line contains, and docs say so.
        let argv_json = cap_argv(&req.argv);
        let req_cwd = req.cwd.clone();
        self.journal_exec_request(client, op, &argv_json, req_cwd.as_deref(), detached);
        let fail = |code: &str, msg: String| {
            self.log_client(op, "result", Some(&argv0), None, Some(code), client, true);
            err(code, msg)
        };
        // 0.6.4: a detached exec takes one of 32 slots, reserved before the
        // spawn and released by the guard on every failure path.
        let slot = if detached {
            match self.detach_slots.reserve() {
                Some(g) => Some(g),
                None => {
                    return fail(
                        control::E_BUSY,
                        format!(
                            "at most {} detached execs may run at once",
                            execlog::MAX_DETACHED
                        ),
                    );
                }
            }
        } else {
            None
        };
        let stdio_len = if detached { 3 } else { stdio.len() };
        let spec = match exec::validate(
            req.argv,
            req.cwd,
            req.env,
            req.tty,
            stdio_len,
            &self.exec_rules,
        ) {
            Ok(s) => s,
            Err(e) => return fail(control::E_BAD_REQUEST, e.to_string()),
        };
        // A detached exec's id is needed for its file names before the spawn;
        // a failed spawn leaves a gap in the ids (never reused).
        let pre_id = detached.then(|| {
            self.next_exec_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        });
        let mut parts: Option<DetachedParts> = None;
        let stdio = if let Some(id) = pre_id {
            match self.detached_stdio(id) {
                Ok((fds, p)) => {
                    parts = Some(p);
                    fds
                }
                Err(e) => return fail(control::E_INTERNAL, format!("detached output: {e}")),
            }
        } else {
            stdio
        };
        let spawned = {
            let _gate = self.spawn_gate.enter_read();
            self.exec.spawn(&spec, stdio, exec::SPAWN_TIMEOUT)
        };
        let sp = match spawned {
            Ok(sp) => {
                // 0.7.0 Gate B2: the helper reports the placement
                // path it actually used. `limits/applied` is
                // written at session start with the host-probed
                // default ("clone3"); if the first spawn reveals
                // the fallback, append a truthful correction
                // record (plan §4). limits.json supplies the
                // effective values; a missing file means "not a
                // limits session", so nothing is appended.
                if self.spawn_path_first_done()
                    && sp.spawn_path.as_deref() == Some("self-move")
                    && let Some(file) = crate::limits::read_limits_file(&self.session_dir)
                {
                    self.journal.limits_applied_corrected(
                        "self-move",
                        &file.scope_unit,
                        &file.effective,
                    );
                }
                sp
            }
            Err(e) => {
                if let Some(p) = &parts {
                    p.remove_files();
                }
                return match e {
                    exec::SpawnError::Exec { message, .. } => fail(control::E_EXEC, message),
                    exec::SpawnError::Internal(m) => fail(control::E_INTERNAL, m),
                };
            }
        };
        // Register for `signal` before the client learns the pid.
        let exec_id = pre_id.unwrap_or_else(|| {
            self.next_exec_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        });
        // Register for `signal` before the client learns the pid. One
        // admission inserts one table entry (info + both status dups +
        // pid-recycling); the idle check therefore sees the exec atomically.
        // No panic path: if a status dup fails (EMFILE), the exec is still
        // listed in `ls --json` (info inserted unconditionally, as the old
        // `exec_info` insert was) but is not signal-able — exactly the old
        // `if let Ok(dup)` skip for the `execs` map, never a panic inside
        // the `admit`/`lease_lock` closure (a panic there would poison the
        // lock for every later admit and idle check).
        // 0.4.1 step 7: registration is admission — it takes the lease lock
        // so an idle check in flight cannot miss this exec and stop the
        // session.
        self.admit(|| {
            let by_pid = sys::dup_cloexec_min(sp.status.as_raw_fd(), 3).ok();
            let by_id = sys::dup_cloexec_min(sp.status.as_raw_fd(), 3).ok();
            let mut table = self.exec_table.lock().expect("exec_table");
            // The info is always recorded (the old `exec_info` insert was
            // unconditional); the signal handles are only present when
            // both dups succeeded. Insertion marks the pid used even when
            // a dup failed (the old `used_pids` marking was unconditional
            // too, conditioned on the first dup — the table keeps the
            // unconditional marking, the safer direction for pid reuse).
            table.insert_info(
                exec_id,
                ExecInfo {
                    pid: sp.pid,
                    argv0: argv0.clone(),
                    tty: req.tty,
                    attach: req.attach,
                    started_epoch_s: epoch_now_s(),
                    detached: detached.then(|| DetachedInfo {
                        seat: client.seat.clone(),
                    }),
                },
            );
            if let (Some(by_pid), Some(by_id)) = (by_pid, by_id) {
                table.set_status(exec_id, by_id, by_pid);
            }
        });
        // 0.6.1: record the exec's seat for its network records.
        self.exec_seats.lock().expect("exec_seats").insert(
            sp.pid,
            Some(ExecSeat {
                seat: client.seat.clone(),
                exec_id: format!("e-{exec_id}"),
            }),
        );
        let ident = ExecIdent {
            exec_id,
            pid: sp.pid,
            attach: req.attach,
            detached: None,
        };
        let drive_started = std::time::Instant::now();
        if let (Some(parts), Some(slot)) = (parts, slot) {
            return self.start_detached_waiter(DetachedStart {
                sp,
                parts,
                slot,
                client: client.clone(),
                argv0,
                ident,
                drive_started,
            });
        }
        let ExecMode::Client(conn) = mode else {
            unreachable!("a detached exec always has its parts");
        };
        let mut w = conn;
        let started = writeln!(
            w,
            "{}",
            ok(json!({ "pid": sp.pid, "exec_id": format!("e-{exec_id}") }))
        );
        // Item 2: duration is measured from just before the drive loop to
        // the outcome — the whole "running" lifetime, including a cancel
        // grace. `Instant` (not a wall clock) so it is monotonic.
        let drive_started = std::time::Instant::now();
        let (outcome, cancelled) = if started.is_ok() {
            // `drive_from_with_flag` (Mashūra round 2): a disconnect
            // *during* the run (TERM after POLLRDHUP) is reported as
            // cancelled, not just a signal death.
            exec::drive_from_with_flag(
                &sp.status,
                sp.pending,
                conn.as_raw_fd(),
                exec::CANCEL_GRACE,
                false,
            )
        } else {
            // Client already gone: cancel through the normal path.
            exec::drive_from_with_flag(&sp.status, sp.pending, -1, std::time::Duration::ZERO, true)
        };
        let duration_ms = drive_started.elapsed().as_millis();
        self.exec_table.lock().expect("exec_table").remove(exec_id);
        self.note_exec_exit(exec_id);
        // 0.6.1: the pid→seat entry lives with the exec; children of
        // the program share the pid namespace but are not the exec
        // itself, so the entry is removed with the exec.
        self.exec_seats.lock().expect("exec_seats").remove(&sp.pid);
        let (res, line) = match outcome {
            exec::Outcome::Exited(exec::Exit::Code(c)) => ("ok", json!({ "exit": { "code": c } })),
            exec::Outcome::Exited(exec::Exit::Signal(n)) => (
                "ok",
                json!({ "exit": { "signal": control::signal_name(n) } }),
            ),
            exec::Outcome::Lost => ("lost", json!({ "exit": { "lost": true } })),
        };
        self.log_client(
            "exec",
            "result",
            Some(&argv0),
            None,
            Some(res),
            client,
            true,
        );
        // Item 2: one `exec/exit` record on every post-spawn end path.
        // `Outcome::Lost` (status socket EOF/poll error) covers session
        // stop while running and monitor death; `Exited(Signal)` covers
        // signal-op, client-cancel (TERM/KILL) and any other signal death.
        // The spawn-failure paths above never reach here — they already
        // write `exec/result` with the error code and ran nothing.
        match outcome {
            exec::Outcome::Exited(exit) => {
                self.journal_exec_exit(client, Some(&exit), cancelled, false, duration_ms, ident)
            }
            exec::Outcome::Lost => {
                self.journal_exec_exit(client, None, cancelled, true, duration_ms, ident)
            }
        }
        line
    }

    /// The stdio of a detached exec and the pumps that drain it: stdin is
    /// `/dev/null`; stdout and stderr are pipes whose read ends feed one
    /// file each in `<workspace>/exec/`. The write ends travel to the helper
    /// inside the returned fds and are closed by `spawn`, so the pumps see
    /// EOF when the program and its children close the pipes.
    fn detached_stdio(&self, exec_id: u64) -> io::Result<(Vec<OwnedFd>, DetachedParts)> {
        let dir = execlog::exec_dir(&self.workspace_dir)?;
        let stdin = OwnedFd::from(fs::File::open("/dev/null")?);
        let (out_r, out_w) = execlog::pipe()?;
        let (err_r, err_w) = execlog::pipe()?;
        let paths = DetachedPaths {
            state: execlog::exec_file(&dir, &self.incarnation, exec_id, "state.json"),
            stdout: execlog::exec_file(&dir, &self.incarnation, exec_id, "stdout"),
            stderr: execlog::exec_file(&dir, &self.incarnation, exec_id, "stderr"),
        };
        let so = execlog::start_pump(out_r, &paths.stdout)?;
        let se = match execlog::start_pump(err_r, &paths.stderr) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&paths.stdout);
                return Err(e);
            }
        };
        Ok((
            vec![stdin, out_w, err_w],
            DetachedParts {
                exec_id,
                paths,
                stdout: so,
                stderr: se,
            },
        ))
    }

    /// Deliver `sig` to a live exec through its status socket (the `K <n>`
    /// path, as `signal`). `false` when the exec is not live or not
    /// signal-able.
    fn signal_exec(&self, exec_id: u64, sig: i32) -> bool {
        table_signal(&self.exec_table.lock().expect("exec_table"), exec_id, sig)
    }

    /// Register a started detached exec, write its first state file, answer
    /// the request and hand the exec to its waiter thread. The reply is the
    /// connection's only line; the exec runs on after the client is gone.
    fn start_detached_waiter(self: &Arc<Self>, d: DetachedStart) -> Value {
        let DetachedStart {
            sp,
            parts,
            slot,
            client,
            argv0,
            ident,
            drive_started,
        } = d;
        let started = crate::session::rfc3339_now();
        let base = execlog::ExecState {
            schema: execlog::STATE_SCHEMA.into(),
            incarnation: self.incarnation.clone(),
            exec_id: format!("e-{}", ident.exec_id),
            seat: client.seat.clone(),
            argv0: argv0.clone(),
            started: started.clone(),
            ended: None,
            state: "running".into(),
            exit_code: None,
            signal: None,
            signal_name: None,
            cause: None,
            pid: sp.pid,
            output_open: true,
            stdout: execlog::StreamCounts::default(),
            stderr: execlog::StreamCounts::default(),
            supervisor_pid: Some(std::process::id() as i32),
            supervisor_start: sys::stat_starttime(std::process::id() as i32).ok(),
        };
        let entry = Arc::new(execlog::DetachedExec::new(
            ident.exec_id,
            client.seat.clone(),
            argv0.clone(),
            sp.pid,
            started,
            Arc::clone(&parts.stdout),
            Arc::clone(&parts.stderr),
            base,
            parts.paths.state.clone(),
        ));
        // Best effort: a state file that cannot be written does not stop the
        // exec (the live entry still answers); the end write is retried.
        entry.update(|_| {});
        // A rotation moves a stream's `base`: write the state file again.
        // Weak, so the streams do not keep their own exec alive.
        for st in [&entry.stdout, &entry.stderr] {
            let w = Arc::downgrade(&entry);
            st.set_on_rotate(Arc::new(move || {
                if let Some(e) = w.upgrade() {
                    e.update(|_| {});
                }
            }));
        }
        self.detached.insert(Arc::clone(&entry));
        let reply = ok(json!({
            "pid": sp.pid,
            "exec_id": format!("e-{}", ident.exec_id),
            "incarnation": self.incarnation,
            "detached": true,
        }));
        let shared = Arc::clone(self);
        let (exec_id, pid) = (ident.exec_id, ident.pid);
        let ctx = DetachedWaiter {
            status: sp.status,
            pending: sp.pending,
            entry,
            client,
            argv0,
            ident,
            drive_started,
            _slot: slot,
        };
        let spawned = std::thread::Builder::new()
            .name("exec-waiter".into())
            .spawn(move || shared.detached_wait(ctx));
        if let Err(e) = spawned {
            // The closure (and with it the status socket) is dropped: the
            // monitor kills the program group. Undo the registration.
            self.exec_table.lock().expect("exec_table").remove(exec_id);
            self.note_exec_exit(exec_id);
            self.exec_seats.lock().expect("exec_seats").remove(&pid);
            self.detached.remove(exec_id);
            return err(control::E_INTERNAL, format!("waiter thread: {e}"));
        }
        reply
    }

    /// The waiter of one detached exec (plan 2.7, B9, B10): block on the
    /// status socket only, decide the cause, let the pumps drain (bounded),
    /// write the final state, journal `exec/exit`, then drop the exec from
    /// every table (the registry last, so the stop sequence waits for the
    /// journal record).
    fn detached_wait(self: Arc<Self>, w: DetachedWaiter) {
        let outcome = exec::wait_exit(&w.status, w.pending);
        let (exit, lost) = match outcome {
            exec::Outcome::Exited(x) => (Some(x), false),
            exec::Outcome::Lost => (None, true),
        };
        // A closed status socket is `lost` unless the session is stopping:
        // the stop flag is set right after init is gone, so give it a moment.
        let stopping = if lost {
            self.detached.wait_stopping(execlog::STOP_FLAG_WAIT)
        } else {
            self.detached.is_stopping()
        };
        // 0.6.7 (C3): the cause is provisional here and finalised under the
        // `exec_table` lock below (the same lock `signal_exec` delivers
        // through), so a late `exec-signal` arriving during the drain
        // cannot slip into the gap between the check and the removal.
        let mut cause = execlog::detached_cause(
            exit,
            stopping,
            w.entry.signalled.load(std::sync::atomic::Ordering::SeqCst),
        );
        let duration_ms = w.drive_started.elapsed().as_millis();
        // The state turns final as soon as the status line is in (B10); the
        // pumps get a bounded time to drain, then the counters are written
        // once more.
        w.entry.update(|st| {
            st.ended = Some(crate::session::rfc3339_now());
            st.cause = Some(cause.into());
            match exit {
                Some(exec::Exit::Code(c)) => {
                    st.state = "exited".into();
                    st.exit_code = Some(c);
                }
                Some(exec::Exit::Signal(n)) => {
                    st.state = "signalled".into();
                    st.signal = Some(n);
                    st.signal_name = Some(control::signal_name(n).to_owned());
                }
                None => st.state = if stopping { "signalled" } else { "lost" }.into(),
            }
        });
        let _ = execlog::wait_pumps(&[&w.entry.stdout, &w.entry.stderr], execlog::DRAIN_WAIT);
        w.entry.update(|_| {});
        self.log_client(
            "exec",
            "result",
            Some(&w.argv0),
            None,
            Some(if lost && !stopping { "lost" } else { "ok" }),
            &w.client,
            true,
        );
        let (exec_id, pid) = (w.ident.exec_id, w.ident.pid);
        // 0.6.7 (C3): finalise the cause and remove the entry inside ONE
        // `exec_table` critical section. A signal delivered before this
        // point set `signalled` under the same lock, so the check sees it;
        // after removal `signal_exec` finds no entry and refuses. The
        // `Exit::Code` arm is unaffected (`detached_cause` returns "exit"
        // regardless), so a signal after a clean exit cannot misclassify.
        // No journal/state I/O happens under the lock: the state file
        // update happens after the section; the entry removal is inside
        // it, so no signal can be delivered into the gap.
        {
            let mut g = self.exec_table.lock().expect("exec_table");
            cause = execlog::detached_cause(
                exit,
                stopping,
                w.entry.signalled.load(std::sync::atomic::Ordering::SeqCst),
            );
            g.remove(exec_id);
        }
        self.note_exec_exit(exec_id);
        if w.entry.snapshot().cause.as_deref() != Some(cause) {
            w.entry.update(|st| st.cause = Some(cause.into()));
        }
        let mut ident = w.ident;
        ident.detached = Some(DetachedIdent {
            incarnation: self.incarnation.clone(),
            seat: w.client.seat.clone(),
            cause,
        });
        self.journal_exec_exit(
            &w.client,
            exit.as_ref(),
            false,
            lost && !stopping,
            duration_ms,
            ident,
        );
        self.exec_seats.lock().expect("exec_seats").remove(&pid);
        self.detached.remove(exec_id);
        // 0.6.5 (round 2 finding): prune AFTER the drain and the final state
        // write below, so prune never unlinks files under a live pump.
        // B10 (round 2): a grandchild may hold the pipes past `DRAIN_WAIT`.
        // Keep this entry alive (its rotation hook is a `Weak` to it, and it
        // owns the state-file writer) until both pumps have seen EOF, then
        // write the final counters and `output_open: false`. The pumps end
        // at the latest when the session's sandbox is gone.
        while !execlog::wait_pumps(
            &[&w.entry.stdout, &w.entry.stderr],
            std::time::Duration::from_secs(1),
        ) {}
        w.entry.update(|_| {});
        self.prune_exec_logs();
    }

    /// Retention of finished execs' files (plan 2.5): at supervisor start
    /// and after each exec finishes; never touches a running exec.
    fn prune_exec_logs(&self) {
        let dir = self.workspace_dir.join("exec");
        let oldest = crate::journal::oldest_ts(&self.workspace_dir);
        execlog::prune(
            &dir,
            &self.incarnation,
            oldest.as_deref(),
            execlog::MAX_FINISHED,
        );
    }

    /// The session-stop sequence for detached execs (plan 7 B9); returns the
    /// `detached_execs_ended` list for `session/stop`.
    fn stop_detached(&self) -> Vec<Value> {
        let ended = execlog::stop_sequence(
            &self.detached,
            &self.incarnation,
            &|id, sig| {
                self.signal_exec(id, sig);
            },
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(5),
        );
        let mut all = self.stop_ended.lock().expect("stop_ended");
        all.extend(ended);
        all.clone()
    }

    /// The authorization target of an exec op (plan 7 B11): for `execsignal`
    /// the seat that started a live detached exec of this incarnation; `None`
    /// for anything unknown, other, or not an `execsignal`.
    fn exec_target(&self, req: &Request) -> Option<authz::ExecTarget> {
        let Request::ExecSignal {
            exec_id,
            incarnation,
            ..
        } = req
        else {
            return None;
        };
        exec_target_of(
            &self.detached,
            &self.incarnation,
            exec_id,
            incarnation.as_deref(),
        )
    }

    /// Resolve `exec_id` + optional `incarnation` to `(id, incarnation)`.
    fn exec_ref(&self, exec_id: &str, incarnation: Option<&str>) -> Result<(u64, String), Value> {
        let Some(id) = execlog::parse_exec_id(exec_id) else {
            return Err(err(
                control::E_BAD_REQUEST,
                format!("invalid exec_id {exec_id:?}"),
            ));
        };
        let inc = incarnation.unwrap_or(&self.incarnation);
        if !execlog::valid_incarnation(inc) {
            return Err(err(control::E_BAD_REQUEST, "invalid incarnation"));
        }
        Ok((id, inc.to_owned()))
    }

    fn state_path(&self, inc: &str, id: u64) -> PathBuf {
        execlog::exec_file(&self.workspace_dir.join("exec"), inc, id, "state.json")
    }

    /// `execstatus`: the live entry when there is one, else the state file.
    fn do_execstatus(&self, exec_id: &str, incarnation: Option<&str>) -> Value {
        let (id, inc) = match self.exec_ref(exec_id, incarnation) {
            Ok(x) => x,
            Err(e) => return e,
        };
        if inc == self.incarnation
            && let Some(e) = self.detached.get(id)
        {
            return ok(execlog::status_json(&e.snapshot()));
        }
        match execlog::read_state(&self.state_path(&inc, id)) {
            Ok(st) => ok(execlog::status_json(&execlog::effective_state(
                st,
                &self.incarnation,
            ))),
            Err(_) => err(
                control::E_NOT_FOUND,
                format!("no exec {exec_id} of incarnation {inc}"),
            ),
        }
    }

    /// `execoutput`: read one stream from an absolute offset (plan 2.4, B10).
    fn do_execoutput(
        &self,
        exec_id: &str,
        incarnation: Option<&str>,
        stream: Option<&str>,
        offset: u64,
        max: Option<u64>,
    ) -> Value {
        let (id, inc) = match self.exec_ref(exec_id, incarnation) {
            Ok(x) => x,
            Err(e) => return e,
        };
        let stream = stream.unwrap_or("stdout");
        if stream != "stdout" && stream != "stderr" {
            return err(
                control::E_BAD_REQUEST,
                format!("stream must be stdout or stderr, not {stream:?}"),
            );
        }
        let max = max
            .map_or(execlog::READ_MAX, |m| m as usize)
            .min(execlog::READ_MAX);
        let live = (inc == self.incarnation)
            .then(|| self.detached.get(id))
            .flatten();
        let (out, st) = if let Some(e) = live {
            let s = if stream == "stdout" {
                &e.stdout
            } else {
                &e.stderr
            };
            // Pump EOF and the final state are observed before the read:
            // both only ever turn true, so `total` cannot grow after them
            // and `eof` cannot be early (B10).
            let pump_eof = s.eof.load(std::sync::atomic::Ordering::SeqCst);
            let final_state = execlog::is_final(&e.snapshot().state);
            let out = s.read(offset, max);
            (out, (final_state, pump_eof, e.snapshot()))
        } else {
            let st = match execlog::read_state(&self.state_path(&inc, id)) {
                Ok(st) => execlog::effective_state(st, &self.incarnation),
                Err(_) => {
                    return err(
                        control::E_NOT_FOUND,
                        format!("no exec {exec_id} of incarnation {inc}"),
                    );
                }
            };
            let counts = if stream == "stdout" {
                st.stdout
            } else {
                st.stderr
            };
            let dir = self.workspace_dir.join("exec");
            let path = execlog::exec_file(&dir, &inc, id, stream);
            let out = execlog::layout_from_files(&path, counts.base)
                .and_then(|l| execlog::read_layout(&l, offset, max));
            // No live pump: the files are all there is (a foreign or
            // finished exec), and the state file says whether it ended.
            (out, (execlog::is_final(&st.state), !st.output_open, st))
        };
        let (final_before, pump_eof_before, st) = st;
        let out = match out {
            Ok(o) => o,
            Err(e) => return err(control::E_INTERNAL, format!("reading output: {e}")),
        };
        let eof = execlog::output_eof(final_before, pump_eof_before, out.next, out.total);
        ok(json!({
            "data_b64": execlog::b64_encode(&out.data),
            "offset": out.offset,
            "next": out.next,
            "total": out.total,
            "oldest": out.oldest,
            "rotated_away": out.rotated_away,
            "eof": eof,
            "state": st.state,
        }))
    }

    /// `execsignal`: TERM/INT/KILL/HUP to a live detached exec of this
    /// incarnation, through the status socket (`K <n>`). The seat is checked
    /// once more here, under the registry, at delivery (B11).
    fn do_execsignal(
        &self,
        client: &authz::ClientRecord,
        exec_id: &str,
        incarnation: Option<&str>,
        signal: &str,
    ) -> Value {
        self.log_client(
            "execsignal",
            "request",
            None,
            None,
            Some(signal),
            client,
            true,
        );
        let Some(sig) = control::parse_exec_signal(signal) else {
            return err(
                control::E_BAD_REQUEST,
                format!("signal must be TERM, INT, KILL or HUP, not {signal:?}"),
            );
        };
        let (id, inc) = match self.exec_ref(exec_id, incarnation) {
            Ok(x) => x,
            Err(e) => return e,
        };
        if inc != self.incarnation {
            return err(
                control::E_BAD_REQUEST,
                format!(
                    "{exec_id} belongs to incarnation {inc}, the live one is {}; only a live exec can be signalled",
                    self.incarnation
                ),
            );
        }
        let Some(e) = self.detached.get(id) else {
            return err(
                control::E_NOT_FOUND,
                format!("no running detached exec {exec_id}"),
            );
        };
        if client.seat_role == Some(crate::seats::Role::Member) && e.seat != client.seat {
            self.log_client(
                "execsignal",
                "refused",
                None,
                None,
                Some("not the seat that started the exec"),
                client,
                false,
            );
            return err(
                control::E_UNAUTHORIZED,
                "a member may signal only execs started by its own seat",
            );
        }
        // 0.6.7 (C3): delivery and `signalled` happen inside ONE
        // `exec_table` critical section: `signalled` is set only when the
        // entry exists and the delivery succeeded. `detached_wait`
        // finalises the cause and removes the entry in the same lock, so
        // a signal cannot land in the gap between the swap and the
        // delivery (which would mark an exec that can no longer receive
        // a signal, or restore a false `signalled` after the waiter
        // already read it).
        let delivered = {
            let g = self.exec_table.lock().expect("exec_table");
            let ok = table_signal(&g, id, sig);
            if ok {
                e.signalled.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            ok
        };
        if !delivered {
            return err(
                control::E_NOT_FOUND,
                format!("detached exec {exec_id} has ended or cannot be signalled"),
            );
        }
        let _ = self.journal.append(
            "execsignal/delivered",
            Some(journal_client(client)),
            json!({
                "exec_id": format!("e-{id}"),
                "incarnation": self.incarnation,
                "signal": control::signal_name(sig),
                "seat": client.seat,
                "seq": client.seq,
            }),
        );
        ok(json!({ "exec_id": format!("e-{id}"), "incarnation": self.incarnation }))
    }

    /// `signal`: deliver to a live exec'd program of *this* session only.
    /// Accepts `exec_id` (preferred) or `pid` (deprecated for 0.2 clients).
    fn do_signal(
        &self,
        _auth: &authz::Authorized,
        client: &authz::ClientRecord,
        exec_id: Option<String>,
        pid: Option<i32>,
        signal: &str,
    ) -> Value {
        self.log_client("signal", "request", None, None, Some(signal), client, true);
        let Some(sig) = control::parse_signal(signal) else {
            return err(control::E_BAD_REQUEST, format!("unknown signal {signal:?}"));
        };
        // Prefer exec_id; fall back to pid for 0.2 clients.
        if let Some(eid) = exec_id {
            let eid_num = eid.strip_prefix("e-").and_then(|n| n.parse::<u64>().ok());
            let Some(eid_num) = eid_num else {
                return err(control::E_BAD_REQUEST, format!("invalid exec_id {eid:?}"));
            };
            let table = self.exec_table.lock().expect("exec_table");
            if let Some(m) = legacy_signal_refusal(&table, Some(eid_num), None) {
                return err(control::E_BAD_REQUEST, m);
            }
            let Some(h) = table.by_id(eid_num) else {
                return err(
                    control::E_NOT_FOUND,
                    format!("no running exec with exec_id {eid}"),
                );
            };
            return match sys::send_all(h.as_raw_fd(), exec::format_kill(sig).as_bytes()) {
                Ok(()) => ok(json!({})),
                Err(e) => err(control::E_INTERNAL, e.to_string()),
            };
        }
        // Deprecated pid path: reject if the pid has been recycled.
        let Some(pid) = pid else {
            return err(
                control::E_BAD_REQUEST,
                "signal requires exec_id or pid".to_owned(),
            );
        };
        let table = self.exec_table.lock().expect("exec_table");
        if let Some(m) = legacy_signal_refusal(&table, None, Some(pid)) {
            return err(control::E_BAD_REQUEST, m);
        }
        if table.is_recycled(pid) {
            return err(
                control::E_NOT_FOUND,
                format!("pid {pid} has been recycled; use exec_id"),
            );
        }
        let Some(h) = table.by_pid(pid) else {
            return err(
                control::E_NOT_FOUND,
                format!("no running exec with pid {pid}"),
            );
        };
        match sys::send_all(h.as_raw_fd(), exec::format_kill(sig).as_bytes()) {
            Ok(()) => ok(json!({})),
            Err(e) => err(control::E_INTERNAL, e.to_string()),
        }
    }

    /// 0.4.1 step 3: the live per-session view for `ls --json`: currently
    /// connected clients and live execs (including attaches). Never blocks; a
    /// client with no requests yet is still listed (label "connected").
    fn session_info(&self, _auth: &authz::Authorized) -> Value {
        // 0.5.0 (B4): the failed-journal-write count for `ls --json` (additive).
        // A caller that does not know it ignores it (Value → JSON object).
        let journal_failures = self.journal.failures();
        let journal_bytes: u64 = journal_files(&self.workspace_dir)
            .iter()
            .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        let clients: Vec<Value> = self
            .conns
            .lock()
            .expect("conns")
            .clients
            .values()
            .map(|c| {
                json!({
                    "uid": c.uid,
                    "pid": c.pid,
                    "label": c.label,
                    "label_source": c.label_source,
                    "connected_since": c.connected_since,
                })
            })
            .collect();
        let now_epoch_s = epoch_now_s();
        let (execs, oldest_age_s) = {
            let table = self.exec_table.lock().expect("exec_table");
            let oldest = oldest_exec_age_s(table.infos().map(|(_, e)| e), now_epoch_s);
            let list: Vec<Value> = table
                .infos()
                .map(|(id, e)| exec_info_json(id, e, &self.incarnation, now_epoch_s))
                .collect();
            (list, oldest)
        };
        // `"starting"`: a service whose readiness has not passed yet is
        // reported as starting. `start_in_sandbox_service` inserts the
        // state as "starting"; only the readiness pass (in
        // `start_in_sandbox_services` via `wait_service_readiness`) and
        // the exit detect below flip it. Before this change every service
        // was inserted as "ready" and `"starting"` never appeared.
        let services: Vec<Value> = self
            .services
            .lock()
            .expect("services")
            .values()
            .map(|s| {
                json!({
                    "name": s.name,
                    "pid": s.pid,
                    "socket": s.socket,
                    "state": s.state,
                    "exit": s.exit,
                })
            })
            .collect();
        let active_exec_count = execs.len();
        ok(
            json!({ "clients": clients, "execs": execs, "services": services,
                   "active_exec_count": active_exec_count,
                   "oldest_exec_age_s": oldest_age_s,
                   "supervisor_uptime_s": now_epoch_s.saturating_sub(self.started_epoch_s),
                   "journal_failures": journal_failures, "journal_bytes": journal_bytes,
                   "workspace": self.workspace.id,
                   "supervisor_pid": std::process::id(),
                   "incarnation": self.incarnation }),
        )
    }

    /// 0.5.0 (B6): handle a `note` op. The text is stored in the journal
    /// verbatim (never parsed, interpreted or executed, here or anywhere) and
    /// the record is returned. The journal write *is* the operation, so a
    /// failure returns an error to the caller (the one exception to rule 5).
    /// `kind` is validated to `note` or `marker` and the text is capped at
    /// 8 KiB.
    fn do_note(
        &self,
        _auth: &authz::Authorized,
        client: &authz::ClientRecord,
        kind: &str,
        text: &str,
    ) -> Value {
        if !matches!(kind, "note" | "marker") {
            return err(
                control::E_BAD_REQUEST,
                format!("note kind must be \"note\" or \"marker\", not {kind:?}"),
            );
        }
        if text.len() > 8 * 1024 {
            return err(
                control::E_BAD_REQUEST,
                format!("note text is {} bytes (max 8192)", text.len()),
            );
        }
        let data = json!({ "kind": kind, "text": text });
        match self
            .journal
            .append(kind, Some(journal_client(client)), data)
        {
            Ok(()) => {
                // The record's `wseq` is assigned under the flock in `append`;
                // the response echoes only what the caller sent, so the caller
                // can find it with `hisn journal --kind note --last 1`.
                ok(json!({ "kind": kind, "text": text }))
            }
            Err(e) => err(control::E_INTERNAL, e.to_string()),
        }
    }

    /// 0.5.1 (ADR 0021): the seat-management ops (owner-only in the role
    /// table). Journaled with the acting client; the credential is never
    /// journaled, audited or returned more than once.
    fn do_seat_add(
        &self,
        client: &authz::ClientRecord,
        name: &str,
        role: Option<&str>,
        expires: Option<&str>,
    ) -> Value {
        let role = match role {
            Some(r) => match crate::seats::Role::parse(r) {
                Some(r) => r,
                None => {
                    return err(
                        control::E_BAD_REQUEST,
                        format!("unknown role {r:?} (owner, member or observer)"),
                    );
                }
            },
            None => crate::seats::Role::Member,
        };
        if let Some(e) = expires
            && !(e.ends_with('Z') && crate::session::parse_rfc3339_secs(e).is_some())
        {
            return err(
                control::E_BAD_REQUEST,
                format!("expires {e:?} is not an RFC 3339 UTC (Z) timestamp"),
            );
        }
        match crate::seats::add(&self.workspace_dir, name, role, expires.map(str::to_string)) {
            Ok(token) => {
                self.log_client(
                    "seat-add",
                    "request",
                    Some(name),
                    Some(role.as_str()),
                    None,
                    client,
                    true,
                );
                // The one-time credential travels in the response only.
                ok(json!({ "name": name, "role": role.as_str(), "credential": token }))
            }
            Err(e) => err(control::E_BAD_REQUEST, e),
        }
    }

    fn do_seat_ls(&self) -> Value {
        let seats: Vec<Value> = crate::seats::views(&self.workspace_dir)
            .iter()
            .map(|v| {
                json!({ "name": v.name, "role": v.role, "created": v.created,
                        "expires": v.expires, "revoked": v.revoked })
            })
            .collect();
        ok(json!({ "seats": seats }))
    }

    fn do_seat_set_role(&self, client: &authz::ClientRecord, name: &str, role: &str) -> Value {
        let role = match crate::seats::Role::parse(role) {
            Some(r) => r,
            None => {
                return err(
                    control::E_BAD_REQUEST,
                    format!("unknown role {role:?} (owner, member or observer)"),
                );
            }
        };
        match crate::seats::set_role(&self.workspace_dir, name, role) {
            Ok(()) => {
                self.log_client(
                    "seat-set-role",
                    "request",
                    Some(name),
                    Some(role.as_str()),
                    None,
                    client,
                    true,
                );
                ok(json!({ "name": name, "role": role.as_str() }))
            }
            Err(e) => err(control::E_BAD_REQUEST, e),
        }
    }

    fn do_seat_revoke(&self, client: &authz::ClientRecord, name: &str) -> Value {
        match crate::seats::revoke(&self.workspace_dir, name) {
            Ok(()) => {
                self.log_client(
                    "seat-revoke",
                    "request",
                    Some(name),
                    None,
                    None,
                    client,
                    true,
                );
                ok(json!({ "name": name, "revoked": true }))
            }
            Err(e) => err(control::E_BAD_REQUEST, e),
        }
    }

    fn inspect(&self, _auth: &authz::Authorized) -> Value {
        // 0.5.0 (B4): the failed-journal-write count for `ls --json` (additive).
        let journal_failures = self.journal.failures();
        let journal_bytes: u64 = journal_files(&self.workspace_dir)
            .iter()
            .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        let services = {
            let mut svcs = self.services.lock().expect("services");
            // Update service states: check if each service is still alive
            // (P26). A service whose status socket is closed or whose pid
            // is gone has exited.
            for s in svcs.values_mut() {
                let alive = s.status.as_raw_fd();
                let mut pollfds = [libc::pollfd {
                    fd: alive,
                    events: libc::POLLIN,
                    revents: 0,
                }];
                // SAFETY: poll on our own fd, non-blocking.
                let r = unsafe { libc::poll(&mut pollfds[0], 1, 0) };
                if r > 0 && (pollfds[0].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                    // The monitor is gone. The exit status itself is not
                    // recoverable from the status socket (Part 2.3 evidence
                    // note): the pid is in the sandbox pid namespace, so
                    // the supervisor cannot waitpid it; only the monitor
                    // `W` reaps it, and the status stream carries the pid
                    // but no exit code on this path without new plumbing
                    // across threads. `exit` therefore stays None for
                    // in-sandbox services (as before); the state flip is
                    // the truthful part.
                    s.state = "exited";
                }
            }
            svcs.values()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "pid": s.pid,
                        "socket": s.socket,
                        "state": s.state,
                        "exit": s.exit,
                    })
                })
                .collect::<Vec<_>>()
        };
        let policy_redacted = redact_env_set(&self.resolved_toml);
        match fs::read_to_string(format!("/proc/{}/mountinfo", self.init_pid)) {
            Ok(mi) => ok(json!({
                "schema": "hisn-inspect/v1",
                "mountinfo": mi,
                "policy": policy_redacted,
                "risk": self.risk.iter().map(|e| json!({
                    "capability": e.capability,
                    "label": e.label.kebab(),
                })).collect::<Vec<_>>(),
                "services": services,
                // The supervisor's own descriptor count: the leak suite (L19)
                // cannot read /proc/<supervisor>/fd (non-dumpable after the
                // userns change), so the supervisor reports it itself.
                "supervisor_fds": open_fd_count().ok(),
                // 0.5.0 (B4): the failed-journal-write count (additive).
                "journal_failures": journal_failures,
                "journal_bytes": journal_bytes,
            })),
            Err(e) => err(
                control::E_INTERNAL,
                format!("cannot read sandbox mountinfo: {e}"),
            ),
        }
    }
}

/// The fields of an `exec` request, as they arrive from the control socket.
struct ExecRequest {
    argv: Vec<String>,
    cwd: Option<String>,
    env: std::collections::BTreeMap<String, String>,
    tty: bool,
    /// 0.4.0 step 2: when true, this is an attach (interactive shell).
    attach: bool,
    /// 0.6.4: detached (no client stdio).
    detach: bool,
}

struct Ctl {
    sh: Arc<Shared>,
}

impl Handler for Ctl {
    fn authorize(&self, peer: &UnixStream) -> std::result::Result<(), String> {
        let fd = peer.as_raw_fd();
        let (pid, uid) = sys::peer_cred(fd).map_err(|e| e.to_string())?;
        // Prefer a pidfd (immune to pid reuse); fall back to the credential pid.
        let alive = match sys::peer_pidfd(fd) {
            Ok(pfd) => sys::pidfd_alive(pfd.as_raw_fd()),
            Err(_) => true,
        };
        let decision = authorize_peer(
            uid,
            self.sh.uid,
            sys::ns_inode(pid, "pid"),
            self.sh.sandbox_pidns,
            sys::is_descendant_of(pid, self.sh.init_pid),
            alive,
        )
        .map_err(|r| format!("{r:?}"));
        if let Err(reason) = &decision {
            // The peer is never told why (POLICY-SPEC §7), but the operator
            // must be able to see it: audit log + the supervisor's stderr.
            self.sh
                .log("auth", "refused", None, None, Some(reason), Some(pid));
            eprintln!("hisn: control: refused peer pid {pid} uid {uid}: {reason}");
        }
        decision
    }

    fn connect(&self, conn: ConnId) {
        self.sh.connect_client(conn);
    }

    /// 0.4.1 R2: a request counts its connection only if it is admitted: an
    /// observer never is, and a mutation the owner-uid decision refuses does
    /// not register. The decision is the same `authz::authorize` `handle` runs.
    fn admit(&self, req: &Request, peer: &UnixStream, _conn: ConnId) -> bool {
        if req.is_observer() {
            return false;
        }
        // The same peer identity `handle` reads (SO_PEERCRED), then the same
        // decision. A refused request does not register.
        let (_, peer_uid) = match sys::peer_cred(peer.as_raw_fd()) {
            Ok((p, u)) => (Some(p), u),
            Err(_) => (None, u32::MAX),
        };
        let client = authz::ClientRecord {
            uid: peer_uid,
            pid: None,
            label: String::new(),
            label_source: "none".to_string(),
            req_id: None,
            seq: 0,
            principal: None,
            seat: None,
            seat_role: None,
        };
        let session = self.sh.session_auth();
        let credential = match req.client_field().and_then(|c| c.seat_token.clone()) {
            Some(token) if !token.is_empty() => self.sh.verify_credential(&token),
            Some(_) => authz::Credential::Rejected(authz::CredentialFailure::Unknown),
            None => authz::Credential::Absent,
        };
        let target = self.sh.exec_target(req);
        authz::authorize_target(&client, &session, &credential, req, target.as_ref()).is_ok()
    }

    fn disconnect(&self, conn: ConnId) {
        self.sh.disconnect_client(conn);
    }

    fn handle(&self, req: Request, fds: Vec<OwnedFd>, peer: &UnixStream, conn: ConnId) -> Value {
        let (peer_pid, peer_uid) = match sys::peer_cred(peer.as_raw_fd()) {
            Ok((p, u)) => (Some(p), u),
            Err(_) => (None, u32::MAX),
        };
        // The single transport entry (0.4.0 step 3, F1): build the client
        // record from SO_PEERCRED (uid, pid — never from the request) plus
        // the client-supplied label/label_source/req_id, and authorize
        // BEFORE any effect.
        let seq = self.sh.next_seq();
        let (label, label_source, req_id) = req
            .client_field()
            .map(|c| {
                (
                    c.label
                        .clone()
                        .unwrap_or_else(|| self.sh.client_label(peer_uid)),
                    c.label_source.clone().unwrap_or_else(|| "none".to_string()),
                    c.req_id.clone(),
                )
            })
            .unwrap_or_else(|| (self.sh.client_label(peer_uid), "none".to_string(), None));
        // The credential is verified before the record is built, so an
        // authenticated seat is stamped on it (server-set, ADR 0021) and
        // every journal/audit line for this request carries the seat.
        let credential = match req.client_field().and_then(|c| c.seat_token.clone()) {
            Some(token) if !token.is_empty() => self.sh.verify_credential(&token),
            Some(_) => authz::Credential::Rejected(authz::CredentialFailure::Unknown),
            None => authz::Credential::Absent,
        };
        let (seat, seat_role) = match &credential {
            authz::Credential::Authenticated { name, role } => (Some(name.clone()), Some(*role)),
            _ => (None, None),
        };
        let client = authz::ClientRecord {
            uid: peer_uid,
            pid: peer_pid,
            label,
            label_source,
            req_id,
            seq,
            principal: None,
            seat,
            seat_role,
        };
        let session = self.sh.session_auth();
        let target = self.sh.exec_target(&req);
        let auth =
            match authz::authorize_target(&client, &session, &credential, &req, target.as_ref()) {
                Ok(a) => a,
                Err(refusal) => {
                    self.sh.log_client(
                        refusal.op.name(),
                        "refused",
                        None,
                        None,
                        Some(&refusal.reason),
                        &client,
                        false,
                    );
                    return err(control::E_UNAUTHORIZED, refusal.reason);
                }
            };
        // 0.4.1 R2: an observer request (sessioninfo, inspect, list) creates no
        // member, touches no lease, and refines no client record. Only the
        // authorized mutations that count as clients do those writes.
        if !req.is_observer() {
            self.sh.record_member(&client);
            self.sh.touch_lease();
            self.sh.update_client(conn, &client);
        }
        // 0.6.4: a detached exec is refused (nothing spawned) unless it
        // declares revision 4, and never takes descriptors, tty or attach.
        if let Some((code, msg)) = control::check_detach(&req, fds.len()) {
            self.sh
                .log_client("exec", "refused", None, None, Some(code), &client, false);
            return err(code, msg);
        }
        match req {
            Request::Exec {
                argv,
                cwd,
                env,
                tty,
                attach,
                detach,
                client: _,
            } => {
                if attach {
                    // 0.4.0 step 2: an attach is an exec with the session's
                    // shell ($SHELL from the env snapshot, else /bin/sh) in
                    // the session cwd. The base env is the session snapshot.
                    let shell = if argv.is_empty() {
                        self.sh
                            .exec_rules
                            .base_env
                            .get("SHELL")
                            .cloned()
                            .unwrap_or_else(|| "/bin/sh".into())
                    } else {
                        argv[0].clone()
                    };
                    let attach_argv = if argv.is_empty() {
                        vec![shell.clone(), "-l".into()]
                    } else {
                        argv
                    };
                    let attach_cwd = cwd.or_else(|| Some(self.sh.exec_rules.default_cwd.clone()));
                    return self.sh.do_exec(
                        &auth,
                        &client,
                        ExecRequest {
                            argv: attach_argv,
                            cwd: attach_cwd,
                            env,
                            tty: true,
                            attach: true,
                            detach: false,
                        },
                        fds,
                        peer,
                    );
                }
                self.sh.do_exec(
                    &auth,
                    &client,
                    ExecRequest {
                        argv,
                        cwd,
                        env,
                        tty,
                        attach: false,
                        detach,
                    },
                    fds,
                    peer,
                )
            }
            Request::Signal {
                exec_id,
                pid,
                signal,
                client: _,
            } => self.sh.do_signal(&auth, &client, exec_id, pid, &signal),
            Request::Grant {
                path,
                mode,
                recursive,
                client: _,
            } => self.sh.do_grant(&auth, &client, &path, mode, recursive),
            Request::Revoke {
                path,
                hard,
                kill_holders,
                client: _,
            } => self.sh.do_revoke(&auth, &client, &path, hard, kill_holders),
            Request::List { client: _ } => {
                let _ = &auth;
                let t = self.sh.table.lock().expect("table");
                let grants: Vec<Value> = t
                    .list()
                    .iter()
                    .map(|g| json!({ "path": g.path, "mode": g.mode.as_str(), "recursive": g.recursive, "mount_id": g.mount_id, "ts": g.ts }))
                    .collect();
                ok(json!({ "grants": grants }))
            }
            Request::Inspect { client: _ } => self.sh.inspect(&auth),
            Request::SessionInfo { client: _ } => self.sh.session_info(&auth),
            Request::Note {
                kind,
                text,
                client: _,
            } => self.sh.do_note(&auth, &client, &kind, &text),
            Request::Kill {
                signal,
                incarnation,
                client: _,
            } => {
                if let Some(req_inc) = incarnation.as_deref() {
                    if req_inc.is_empty() {
                        self.sh.log_client(
                            "kill",
                            "refused",
                            None,
                            None,
                            Some("empty incarnation"),
                            &client,
                            false,
                        );
                        return err(control::E_BAD_REQUEST, "incarnation must not be empty");
                    }
                    if req_inc != self.sh.incarnation {
                        self.sh.log_client(
                            "kill",
                            "refused",
                            None,
                            None,
                            Some("incarnation mismatch"),
                            &client,
                            false,
                        );
                        return err(
                            control::E_INCARNATION_MISMATCH,
                            format!(
                                "session incarnation mismatch: requested {req_inc}, live {}",
                                self.sh.incarnation
                            ),
                        );
                    }
                }
                self.sh
                    .log_client("kill", "request", None, None, Some(&signal), &client, true);
                match control::parse_signal(&signal) {
                    None => err(control::E_BAD_REQUEST, format!("unknown signal {signal:?}")),
                    // B9 (round 2): `hisn stop` is this op. A terminating
                    // signal first runs the detached-exec stop sequence (TERM,
                    // KILL after 2 s) while the sandbox and the monitors
                    // still live, then reaches init. Off the control thread,
                    // so the reply is not delayed; a second request while it
                    // runs finds the execs gone or stopping.
                    Some(s) if matches!(s, libc::SIGTERM | libc::SIGINT | libc::SIGHUP) => {
                        let sh = Arc::clone(&self.sh);
                        thread::spawn(move || {
                            let _ = sh.stop_detached();
                            let _ = sys::kill(sh.init_pid, s);
                        });
                        ok(json!({}))
                    }
                    Some(s) => match sys::kill(self.sh.init_pid, s) {
                        Ok(()) => ok(json!({})),
                        Err(e) => err(control::E_INTERNAL, e.to_string()),
                    },
                }
            }
            // 0.5.1 (ADR 0021, decision E): seat management, owner-only in
            // the role table. The wire ops are one path to the store; the
            // CLI also writes the store directly (one code path, two doors).
            Request::ExecStatus {
                exec_id,
                incarnation,
                client: _,
            } => self.sh.do_execstatus(&exec_id, incarnation.as_deref()),
            Request::ExecOutput {
                exec_id,
                incarnation,
                stream,
                offset,
                max,
                client: _,
            } => self.sh.do_execoutput(
                &exec_id,
                incarnation.as_deref(),
                stream.as_deref(),
                offset,
                max,
            ),
            Request::ExecSignal {
                exec_id,
                incarnation,
                signal,
                client: _,
            } => self
                .sh
                .do_execsignal(&client, &exec_id, incarnation.as_deref(), &signal),
            Request::SeatAdd {
                name,
                role,
                expires,
                client: _,
            } => self
                .sh
                .do_seat_add(&client, &name, role.as_deref(), expires.as_deref()),
            Request::SeatLs { client: _ } => self.sh.do_seat_ls(),
            Request::SeatSetRole {
                name,
                role,
                client: _,
            } => self.sh.do_seat_set_role(&client, &name, &role),
            Request::SeatRevoke { name, client: _ } => self.sh.do_seat_revoke(&client, &name),
        }
    }
}

// --------------------------------------------------------------------- run

/// Longest user name accepted for the sandbox stubs (`useradd` limit).
const MAX_USERNAME: usize = 32;

/// Fallback when the host user cannot be named.
const FALLBACK_USERNAME: &str = "user";

/// May `n` be written into the generated `/etc/passwd` and `/etc/group`
/// and exported as `USER`/`LOGNAME`? Conservative on purpose: no `:`,
/// newline, whitespace or `/`, so a hostile NSS entry cannot add a line or a
/// field to the stubs.
fn valid_username(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_USERNAME
        && !n.starts_with('-')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Turn a user-database lookup into the sandbox user name. The second value
/// is why the fallback was used (logged at `-v`). Pure: unit-tested.
fn pick_username(lookup: io::Result<Option<String>>) -> (String, Option<String>) {
    let why = match lookup {
        Ok(Some(n)) if valid_username(&n) => return (n, None),
        Ok(Some(n)) => format!(
            "host user name is not usable in /etc/passwd ({} bytes, unsupported characters or length)",
            n.len()
        ),
        Ok(None) => "no passwd entry for the host uid".to_owned(),
        Err(e) => format!("getpwuid_r failed: {e}"),
    };
    (FALLBACK_USERNAME.to_owned(), Some(why))
}

/// Host uid, gid and the user name shown inside the sandbox. The name comes
/// from the user database (`getpwuid_r` on the effective uid), never from
/// `$USER`: a scrubbed launch environment (Wakil, `env -i`) has none.
fn getids(verbose: u8) -> (u32, u32, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let euid = rustix::process::geteuid().as_raw();
    let (name, why) = pick_username(sys::passwd_name(euid));
    if verbose > 0 {
        match why {
            Some(w) => eprintln!("hisn: username: using {name:?}: {w}"),
            None => eprintln!("hisn: username: {name:?} (getpwuid_r uid {euid})"),
        }
    }
    (uid, gid, name)
}

/// Resolve policy + flags into the resolved policy, grant list, runtime roots,
/// and the 0.3 surface (services, forwards, host_services, ssh) from the profile.
///
/// The profile document is loaded once here; the risk labels are computed
/// from that same document and carried in [`Prepared::risk_entries`], so a
/// detached start cannot compute them from a second, racy load.
pub struct Prepared {
    pub policy: ResolvedPolicy,
    pub grants: Vec<(String, Mode)>,
    pub roots: Vec<PathBuf>,
    /// Risk labels computed from the loaded profile document (or the CLI
    /// synthesis when no profile is given).
    pub risk_entries: Vec<profile::RiskEntry>,
    /// 0.3 surface: in-sandbox services from the profile.
    pub services: Vec<profile::Service>,
    /// 0.3 surface: forwards from the profile.
    pub forwards: Vec<profile::Forward>,
    /// 0.3 surface: host_services from the profile.
    pub host_services: Vec<profile::HostService>,
    /// 0.3.2: SSH agent config from the profile.
    pub ssh: Option<profile::SshConfig>,
    /// 0.4.1 step 3: the rootfs as the user gave it (a store name or a path),
    /// for `ls`. `None` when the session uses the host toolchain.
    pub rootfs_display: Option<String>,
    /// 0.7.0: effective session limits after the CLI-over-profile
    /// merge. `Limits::none()` when nothing was requested. Block 2
    /// applies these to cgroups; until then `prepare` refuses a
    /// non-empty value (fail closed, Gate B1).
    pub limits: crate::limits::Limits,
    /// 0.7.1 (ADR 0025): effective GPU request after the
    /// CLI-over-profile merge. `None` when GPU is off. The device
    /// checks (fail-closed, `E_GPU_UNAVAILABLE`) run in `run`
    /// before the session dir is created; the checked device list
    /// is passed to the mount planner.
    pub gpu: Option<crate::gpu::GpuRequest>,
    /// Single-resolved `(path, source)` when `--profile` or `--policy` was
    /// used, so `check_prepared_trust` validates the exact loaded file.
    pub profile_origin: Option<(PathBuf, profile::ProfileSource)>,
}

pub fn prepare(args: &RunArgs, uid: u32) -> Result<Prepared> {
    let roots = session::runtime_roots(std::env::var("XDG_RUNTIME_DIR").ok().as_deref(), uid);
    let cwd_base = std::env::current_dir().context("current dir")?;
    let mut profile_origin = None;
    let (pol, base, profile_doc) = match (&args.policy, &args.profile) {
        (Some(f), None) => {
            let abs_f = if f.is_relative() {
                cwd_base.join(f)
            } else {
                f.clone()
            };
            let p = Policy::load(&abs_f).with_context(|| f.display().to_string())?;
            let b = abs_f
                .parent()
                .filter(|b| !b.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or(cwd_base.clone());
            profile_origin = Some((abs_f, profile::ProfileSource::Path));
            (p, b, None)
        }
        (None, Some(spec)) => {
            let (path, source) = profile::resolve_profile_path(spec)?;
            let prof = ProfileDoc::load(&path)?;
            let b = path
                .parent()
                .filter(|b| !b.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or(cwd_base.clone());
            // Trust check: a profile under the session cwd or a rw grant
            // cannot satisfy risk_ack (E_PROFILE_UNTRUSTED). The session cwd
            // is not known yet (it is resolved from the inner policy), so the
            // check runs after resolution, in `run`. Here we just load it.
            profile_origin = Some((path, source));
            let pol = prof.policy.clone();
            (pol, b, Some(prof))
        }
        (None, None) => (Policy::default(), cwd_base.clone(), None),
        // (Some, Some) is rejected by check_command() before we get here.
        _ => unreachable!("--profile and --policy are mutually exclusive (check_command)"),
    };
    // Compute risk from the same document, then destructure the owned
    // profile: overrides/rootfs display need `home`/`net`/`rootfs`; the 0.3
    // surface and ssh move out. No field is cloned (before, `prepare`
    // cloned the whole profile and then four of its fields).
    let mut risk_entries = match &profile_doc {
        Some(prof) => profile::compute_risks(prof),
        None => compute_risk_from_cli(args)?,
    };
    let (home, rootfs, net) = match &profile_doc {
        Some(prof) => (prof.home.clone(), prof.rootfs.clone(), prof.net.clone()),
        None => (None, None, None),
    };
    let (services, forwards, host_services, ssh, limits_cfg, gpu_cfg) = match profile_doc {
        Some(ProfileDoc {
            services,
            forwards,
            host_services,
            ssh,
            limits,
            gpu,
            ..
        }) => (services, forwards, host_services, ssh, limits, gpu),
        None => (Vec::new(), Vec::new(), Vec::new(), None, None, None),
    };
    let ssh = crate::ssh_keys::merge_ssh_config(
        ssh,
        args.ssh_agent,
        &args.ssh_keys,
        args.git_sign,
        args.ssh_agent_socket.as_deref(),
    )?;
    risk_entries.retain(|e| e.capability != "ssh-agent");
    if let Some(ref s) = ssh
        && s.agent
    {
        risk_entries.push(profile::ssh_risk_entry(s));
    }
    // 0.7.0: merge the profile `[limits]` with the CLI flags
    // (plan §5). CLI wins per key. The effective limits are
    // carried in `Prepared::limits` and applied by the launcher
    // (systemd-run scope + cgroup writes, plan §3); a failure to
    // apply them is E_LIMITS_UNAVAILABLE (exit 125) there, never
    // a silently unlimited session.
    // A merge error is a *validation* failure, not unavailability
    // (unreachable through the normal path: Profiles load with
    // surface validation and check_command validates the flags
    // first — but it must not be mislabelled if it ever fires).
    //
    // Empty-table belt-and-braces: `merge_limits` on a
    // Some(default) config returns Limits::none(), so an empty
    // `[limits]` would slip past is_requested(). Today
    // ProfileDoc::load() (Profile::load, with surface validation)
    // rejects it first, but prepare() must not depend on that
    // ordering alone — re-check here, before the merge.
    if let Some(cfg) = &limits_cfg
        && cfg.is_empty()
    {
        return Err(anyhow!(
            "[limits]: must set at least one of memory, swap, cpus, pids"
        ));
    }
    let cli_limits = crate::limits::CliLimits {
        memory: args.memory.clone(),
        cpus: args.cpus,
        pids: args.pids,
    };
    let limits = crate::limits::merge_limits(limits_cfg.as_ref(), &cli_limits)
        .map_err(|why| anyhow!("invalid limits ({why})"))?;
    // 0.7.1 (ADR 0025): effective GPU request, CLI wins over the
    // profile. Validation errors are hard errors here (bad vendor
    // or bad node name — the same errors surface validation
    // produces; normally unreachable because check_command and
    // Profile::parse already rejected them).
    let gpu = crate::gpu::GpuRequest::effective(gpu_cfg.as_ref(), args.gpu, &args.gpu_nodes)
        .map_err(|e| anyhow!("invalid gpu ({e})"))?;
    let ov = Overrides {
        cwd: args.cwd.as_ref().map(|c| {
            if c.is_absolute() {
                c.clone()
            } else {
                cwd_base.join(c)
            }
        }),
        network: args.network.map(|n| match n {
            crate::cli::NetworkArg::None => Network::None,
            crate::cli::NetworkArg::Host => Network::Host,
            crate::cli::NetworkArg::Open => Network::Open,
        }),
        home_persist: args
            .home_persist
            .clone()
            .or_else(|| home.as_ref()?.persist.clone()),
        // 0.3.3: `[net] nameservers` from the profile (no CLI flag).
        nameservers: net.as_ref().and_then(|n| n.nameservers.clone()),
        rootfs_path: match &args.rootfs_path {
            Some(p) => Some(p.to_string_lossy().into_owned()),
            // Strict: a profile naming a rootfs that cannot be resolved is an
            // error, never a silent fall-back to the host toolchain.
            None => rootfs.as_ref().map(profile::rootfs_spec).transpose()?,
        },
        protect_git: args.protect_git,
    };
    // The profile-contributed overrides (home/rootfs/nameservers) use
    // `Profile::overrides()` on the document and are then overridden by
    // the CLI fields above — so the CLI wins, with identical values to
    // the former hand-built `Overrides` (shared construction site).
    let policy = pol.resolve(&base, &ov, &roots)?;
    // 0.4.1 step 3: the display form of the rootfs — the store name when the
    // profile named one, else the path as given.
    let rootfs_display = match &args.rootfs_path {
        Some(p) => Some(p.to_string_lossy().into_owned()),
        None => rootfs
            .as_ref()
            .and_then(|r| r.name.clone().or_else(|| r.path.clone())),
    };
    let grants = args
        .grants
        .iter()
        .map(|g| parse_grant_spec(g).map_err(|e| anyhow!(e)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Prepared {
        policy,
        grants,
        roots,
        risk_entries,
        services,
        forwards,
        host_services,
        ssh,
        rootfs_display,
        limits,
        gpu,
        profile_origin,
    })
}

/// Risk entries when no profile document was loaded: build the synthetic
/// profile from the CLI overrides so the RISK line is still printed
/// (the same synthesis `compute_risk_entries` used before).
fn compute_risk_from_cli(args: &RunArgs) -> Result<Vec<profile::RiskEntry>> {
    if args.home_persist.is_some()
        || args.rootfs_path.is_some()
        || args.gpu
        || !args.gpu_nodes.is_empty()
    {
        let synth = ProfileDoc {
            version: profile::PROFILE_VERSION.to_string(),
            policy: Policy::default(),
            home: args.home_persist.as_ref().map(|p| profile::HomeConfig {
                persist: Some(p.clone()),
            }),
            rootfs: args.rootfs_path.as_ref().map(|p| profile::RootfsConfig {
                name: None,
                path: Some(p.to_string_lossy().into_owned()),
            }),
            net: None,
            ssh: None,
            services: Vec::new(),
            forwards: Vec::new(),
            host_services: Vec::new(),
            docker: None,
            limits: None,
            gpu: (args.gpu || !args.gpu_nodes.is_empty()).then(|| crate::gpu::GpuConfig {
                enabled: true,
                vendor: None,
                render_nodes: (!args.gpu_nodes.is_empty()).then(|| args.gpu_nodes.clone()),
            }),
        };
        Ok(profile::compute_risks(&synth))
    } else {
        Ok(Vec::new())
    }
}

fn mountinfo_check(policy: &ResolvedPolicy, roots: &[PathBuf]) -> Result<()> {
    let mi = fs::read_to_string("/proc/self/mountinfo")
        .context("reading mountinfo (R1b fails closed)")?;
    let mut trees: Vec<(PathBuf, bool)> = vec![(policy.cwd.clone(), true)];
    // 0.3.3: a `src:dst` bind is a host tree (`src`) mounted in the session;
    // the R1b alias check is about host paths, so it checks `src`.
    trees.extend(policy.ro_binds.iter().map(|b| (b.src.clone(), true)));
    trees.extend(policy.rw.iter().map(|p| (p.clone(), false)));
    if let crate::policy::Home::Path(ref p) = policy.home {
        trees.push((p.clone(), false));
    }
    for d in mounts::TOOLCHAIN_DIRS.iter().chain(&[mounts::NIX_DIR]) {
        if Path::new(d).is_dir() {
            trees.push((PathBuf::from(d), true));
        }
    }
    for (t, rec) in trees {
        match alias::check_tree(&mi, &t, rec, roots).map_err(|e| anyhow!("R1b: {e}"))? {
            None => {}
            Some(a) => bail!(
                "R1b: {} aliases the hisn runtime directory: {a:?}",
                t.display()
            ),
        }
    }
    check_policy_mask_aliases(&mi, policy)?;
    Ok(())
}

fn check_policy_mask_aliases(mi: &str, policy: &ResolvedPolicy) -> Result<()> {
    if policy.mask.is_empty() && policy.protect_git == crate::policy::ProtectGit::None {
        return Ok(());
    }
    let mut masks: Vec<(PathBuf, alias::MaskKind)> = policy
        .mask
        .iter()
        .map(|m| {
            let k = if fs::symlink_metadata(m).is_ok_and(|md| md.is_dir()) {
                alias::MaskKind::Dir
            } else {
                alias::MaskKind::File
            };
            (m.clone(), k)
        })
        .collect();
    if policy.protect_git != crate::policy::ProtectGit::None {
        let dot_git = policy.cwd.join(".git");
        if fs::symlink_metadata(&dot_git).is_ok_and(|md| md.is_dir()) {
            let hooks = dot_git.join("hooks");
            if fs::symlink_metadata(&hooks).is_ok_and(|md| md.is_dir()) {
                masks.push((hooks, alias::MaskKind::Dir));
            }
            if policy.protect_git == crate::policy::ProtectGit::All {
                let config = dot_git.join("config");
                if fs::symlink_metadata(&config).is_ok_and(|md| md.is_file()) {
                    masks.push((config, alias::MaskKind::File));
                }
            }
        }
    }
    if let Some(a) = alias::check_mask_aliases(mi, &masks, &pre_mask_binds(policy))
        .map_err(|e| anyhow!("R1b: {e}"))?
    {
        bail!("R1b: policy mask is exposed via an unmasked mount alias: {a:?}");
    }
    Ok(())
}

fn pre_mask_binds(policy: &ResolvedPolicy) -> Vec<alias::BoundTree> {
    let mut b = vec![alias::BoundTree {
        src: policy.cwd.clone(),
        dst: policy.cwd.clone(),
        recursive: true,
    }];
    for r in &policy.ro_binds {
        b.push(alias::BoundTree {
            src: r.src.clone(),
            dst: r.dst.clone(),
            recursive: true,
        });
    }
    for p in &policy.rw {
        b.push(alias::BoundTree {
            src: p.clone(),
            dst: p.clone(),
            recursive: false,
        });
    }
    if let crate::policy::Home::Path(ref p) = policy.home {
        b.push(alias::BoundTree {
            src: p.clone(),
            dst: PathBuf::from(mounts::SANDBOX_HOME),
            recursive: false,
        });
    }
    for d in mounts::TOOLCHAIN_DIRS.iter().chain(&[mounts::NIX_DIR]) {
        if Path::new(d).is_dir() {
            let p = PathBuf::from(d);
            b.push(alias::BoundTree {
                src: p.clone(),
                dst: p,
                recursive: true,
            });
        }
    }
    b
}

fn static_rules(plan: &[mounts::MountOp], policy: &ResolvedPolicy, roots: &[PathBuf]) -> Rules {
    let mut rules = Rules {
        runtime_roots: roots.to_vec(),
        grantable_rw: policy.grantable_rw.clone(),
        ..Default::default()
    };
    for op in plan.iter().filter(|o| mounts::is_mount(&o.kind)) {
        rules.static_mounts.push(op.target.clone());
        if matches!(op.kind, mounts::MountKind::BindRo { .. }) {
            rules.static_ro.push(op.target.clone());
        }
    }
    // /etc is a sealed tmpfs: nothing may be granted writable under it either.
    rules.static_ro.push("/etc".into());
    rules.masks = plan
        .iter()
        .filter(|o| {
            matches!(
                o.kind,
                mounts::MountKind::MaskFile | mounts::MountKind::MaskDir
            )
        })
        .map(|o| o.target.clone())
        .collect();
    rules
}

/// 0.4.1 step 7: `hisn inspect` must not echo a secret-shaped `env.set` value.
/// Parses the resolved-policy TOML and replaces each `env.set` value whose key
/// looks secret (per `env::looks_secret`) with `<redacted>`, then re-serializes.
/// Parsing (not a line rewrite) means a value cannot leak through a multiline
/// TOML string escape. Pure; unit-tested. If the TOML does not parse, the
/// original is returned unchanged (inspect would fail to read it anyway).
pub fn redact_env_set(toml: &str) -> String {
    let mut v: toml::Value = match toml::from_str(toml) {
        Ok(v) => v,
        Err(_) => return toml.to_owned(),
    };
    if let Some(set) = v
        .get_mut("env")
        .and_then(|e| e.get_mut("set"))
        .and_then(|s| s.as_table_mut())
    {
        for (k, val) in set.iter_mut() {
            if crate::env::looks_secret(k) {
                *val = toml::Value::String("<redacted>".into());
            }
        }
    }
    toml::to_string_pretty(&v).unwrap_or_else(|_| toml.to_owned())
}

/// Number of descriptors this process has open (includes the one used to
/// count them, which is constant between calls).
pub fn open_fd_count() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}

/// Exit status of `hisn run` when the session fails to start (before "ready"):
/// a refused profile, a missing risk_ack, a home/persist refusal, a service
/// readiness timeout. The suite and the docs both name 125 (`EXIT_INTERNAL`).
/// A started session passes its command's own status through instead.
pub const EXIT_START_FAILED: i32 = 125;

/// Exit code of `hisn run`.
pub fn run(args: RunArgs, allow_host_abstract: bool, verbose: u8) -> Result<i32> {
    // 0.4.1 step 4: `hisn run --detach` returns as soon as the session is
    // ready. The parent forks a supervisor child (setsid, stdio to
    // <session-dir>/supervisor.log 0600), waits for the control socket to
    // accept (step 2's event wait), prints "<id> <name|-> ready" and exits 0.
    // Without --detach the process becomes the supervisor and blocks until the
    // session ends, exactly as before.
    //
    // 0.7.0 (plan §3): when limits are requested, `run` becomes the
    // Mechanism S launcher instead (see `run_limits_scoped`).
    // Without requested limits, nothing changes (no systemd-run).
    //
    // 0.7.0 Gate B2 fix: the profile document is loaded ONCE per
    // process (F6). The single `prepare` here feeds the launcher
    // (and, for the limits path, travels with the `--args-json`
    // hand-off); run_detached/run_supervisor_inner keep their own
    // `prepare` only when called without one (the non-limits path
    // is unchanged from 0.6.7).
    let (uid, _gid, _username) = getids(verbose);
    let prepared = prepare(&args, uid)?;
    check_prepared_trust(&prepared)?;
    if prepared.limits.is_requested() {
        return run_limits_scoped(args, allow_host_abstract, verbose, prepared, uid);
    }
    if args.detach {
        return run_detached(args, allow_host_abstract, verbose, prepared);
    }
    run_supervisor(args, allow_host_abstract, verbose, prepared)
}

/// The Mechanism S launcher (plan §3). See [`run`] for the
/// outcome mapping. `prepared` is the already-loaded document
/// (single load per process): the inner supervisor reuses it.
fn run_limits_scoped(
    args: RunArgs,
    _allow_host_abstract: bool,
    verbose: u8,
    prepared: Prepared,
    uid: u32,
) -> Result<i32> {
    // Resolve the session id NOW (the launcher needs it for the
    // unit name and the pre-clean lock). A duplicate explicit id
    // is E_EXISTS, not E_LIMITS_UNAVAILABLE (plan §3).
    let id = match &args.session_id {
        Some(i) if crate::policy::is_valid_session_id(i) => i.clone(),
        Some(i) => return Err(anyhow!("invalid session id {i:?}")),
        None => session::random_id()?,
    };
    let roots = session::runtime_roots(std::env::var("XDG_RUNTIME_DIR").ok().as_deref(), uid);
    let root = session::pick_root(&roots);
    let dir_path = root.join(&id);
    if dir_path.is_dir() && !session::is_stale(&dir_path) {
        return Err(anyhow!("session {id} already exists"));
    }
    // Pre-clean + per-id lock (plan §3): held from here until the
    // session dir exists (the inner supervisor creates it shortly
    // after exec). 0.7.0 Gate B2: the lock fd is NOT inherited
    // across systemd-run (Rust opens files O_CLOEXEC); the
    // launcher's hold until "ready" is the mechanism, and the
    // live-dir check is re-run AFTER acquiring the lock, because
    // the pre-lock check raced with a concurrent starter.
    let lock_path = root.join(format!(".hisn-limits-{id}.lock"));
    let lock = {
        use std::os::unix::fs::OpenOptionsExt;
        // The lock file's contents are irrelevant (flock only);
        // truncate so a stale large file cannot linger.
        // Gate B2 (second round): O_NOFOLLOW so a pre-planted
        // symlink in the runtime root cannot redirect the lock.
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .with_context(|| format!("opening limits lock {}", lock_path.display()))?
    };
    // SAFETY: flock(2) on our own fd; the lock is held until the
    // fd closes (the launcher holds it until "ready").
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error()).context("flocking limits lock");
    }
    // 0.7.0 Gate B2: re-check under the lock — a concurrent
    // starter may have created the live dir after our pre-lock
    // check (the E_EXISTS / E_LIMITS_UNAVAILABLE race reviewers
    // flagged).
    if dir_path.is_dir() && !session::is_stale(&dir_path) {
        return Err(anyhow!("session {id} already exists"));
    }
    // Pre-clean (only when no live session dir exists, which we
    // checked above under the lock): stop a leftover scope.
    if !dir_path.is_dir()
        && let Some(systemctl) = crate::limits::find_systemd_tool("systemctl")
    {
        let unit = format!("hisn-{id}.scope");
        let mut cmd = std::process::Command::new(&systemctl);
        cmd.args(["--user", "stop", &unit])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let _ = crate::limits::run_command_timeout(cmd, std::time::Duration::from_secs(5));
        let mut cmd = std::process::Command::new(&systemctl);
        cmd.args(["--user", "reset-failed", &unit])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let _ = crate::limits::run_command_timeout(cmd, std::time::Duration::from_secs(5));
    }
    // Stale-scope cleanup at the same sites as stale dir cleanup
    // (plan §3): best-effort, never fatal.
    crate::limits::cleanup_stale(&roots, uid);

    // R2 (plan §7): a transient scope dies with the user manager
    // (last logout) unless linger is enabled. Warn, never fail:
    // foreground sessions do not need linger.
    if args.detach
        && let Some(loginctl) = crate::limits::find_systemd_tool("loginctl")
        && let Ok(o) = {
            let mut cmd = std::process::Command::new(&loginctl);
            cmd.args(["show-user", &uid.to_string(), "-p", "Linger"])
                .stdout(std::process::Stdio::piped());
            crate::limits::run_command_timeout(cmd, std::time::Duration::from_secs(5))
        }
        && o.status.success()
        && String::from_utf8_lossy(&o.stdout).trim() == "Linger=no"
    {
        eprintln!(
            "hisn: warning: linger is off for this user; \
             a detached limits session will not survive logout \
             (enable with: loginctl enable-linger)"
        );
    }

    let Some(systemd_run) = crate::limits::find_systemd_tool("systemd-run") else {
        return Err(anyhow!(
            "{}: systemd-run not found (absolute path probe of /usr/bin, /bin)",
            crate::limits::E_LIMITS_UNAVAILABLE
        ));
    };
    // 0.7.0 Gate B2: RISK lines are for the CALLER's terminal,
    // printed here in the launcher (run_detached does the same;
    // the inner supervisor's stderr is closed before report_ready,
    // so lines printed there would be lost).
    if !args.quiet_risk {
        print_risk_lines(&prepared.risk_entries, verbose);
    }
    let unit = format!("hisn-{id}.scope");
    // The self path to exec inside the scope. current_exe is the
    // hisn binary; the inner entry is a hidden subcommand.
    let self_exe = std::env::current_exe().with_context(|| {
        format!(
            "{}: cannot locate own executable",
            crate::limits::E_LIMITS_UNAVAILABLE
        )
    })?;
    // Handshake pipe: non-CLOEXEC so it survives exec systemd-run
    // and the re-exec into __supervisor-inner (probe3-verified:
    // fd inheritance through `systemd-run --scope`).
    let (hs_read, hs_write) = {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two descriptors; no CLOEXEC flag.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error()).context("handshake pipe");
        }
        // SAFETY: fresh descriptors we own.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };
    // Secret-safe hand-off: declared --env values never appear in
    // any argv. Move them into a 0600 env file in the runtime
    // root (same trust domain as the session dir) and pass the
    // file via --env-file semantics (identical validation).
    let mut inner_args = RunArgs {
        policy: args.policy.clone(),
        profile: args.profile.clone(),
        cwd: args.cwd.clone(),
        session_id: Some(id.clone()),
        name: args.name.clone(),
        network: args.network,
        allow_host_abstract_sockets: args.allow_host_abstract_sockets,
        ssh_agent_socket: args.ssh_agent_socket.clone(),
        ssh_agent: args.ssh_agent,
        ssh_keys: args.ssh_keys.clone(),
        git_sign: args.git_sign,
        git_user_name: args.git_user_name.clone(),
        git_user_email: args.git_user_email.clone(),
        protect_git: args.protect_git,
        quiet_risk: args.quiet_risk,
        home_persist: args.home_persist.clone(),
        rootfs_path: args.rootfs_path.clone(),
        grants: args.grants.clone(),
        env: Vec::new(),
        workspace: args.workspace.clone(),
        env_files: args.env_files.clone(),
        memory: args.memory.clone(),
        cpus: args.cpus,
        pids: args.pids,
        limits_start_timeout: args.limits_start_timeout,
        gpu: args.gpu,
        gpu_nodes: args.gpu_nodes.clone(),
        // 0.7.0 Gate B2: pass the detach mode through so
        // InitConfig.detach and the tty decision match the
        // non-limits path (inner_args.detach was hardcoded false).
        detach: args.detach,
        json: false,
        ready_fd: None,
        // 0.7.0 Gate B2: the command is forwarded verbatim (it was
        // hardcoded to Vec::new(), so `--detach` always failed).
        command: args.command.clone(),
    };
    let mut env_tmp: Option<PathBuf> = None;
    if !args.env.is_empty() {
        let p = root.join(format!(".hisn-limits-{id}.env"));
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            // Gate B2 (second round): O_NOFOLLOW | O_EXCL —
            // a pre-planted symlink at this predictable path
            // would otherwise be followed, truncating and
            // writing secrets into a target file.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&p)
                .with_context(|| format!("writing limits env file {}", p.display()))?;
            for line in &args.env {
                writeln!(f, "{line}")?;
            }
        }
        inner_args.env_files.push(p.clone());
        env_tmp = Some(p);
    }
    let args_json = serde_json::to_string(&inner_args).map_err(|e| {
        anyhow!(
            "{}: serializing run args: {e}",
            crate::limits::E_LIMITS_UNAVAILABLE
        )
    })?;
    // Spool pipe for systemd-run's stderr (plan §3): the child
    // dups its write end onto fd 2 before exec; the parent reads
    // what systemd-run wrote when the start fails.
    let (err_read, err_write) = {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two descriptors; no CLOEXEC flag so
        // the write end survives exec systemd-run.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), 0) } != 0 {
            if let Some(p) = &env_tmp {
                let _ = std::fs::remove_file(p);
            }
            return Err(io::Error::last_os_error()).context("stderr spool pipe");
        }
        // SAFETY: fresh descriptors we own.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };
    // Gate B2 (second round): keep the caller's real stderr open
    // under a high fd so the inner supervisor can restore it onto
    // fd 2 after startup (foreground sessions must see stderr).
    // Dup before the spool replaces fd 2 in the child. Detached
    // sessions get NO orig_stderr: their stdio is redirected to
    // supervisor.log by report_ready, and re-holding the caller's
    // tty/pipe would defeat --detach (fd-ownership review).
    let orig_stderr: Option<OwnedFd> = if args.detach {
        None
    } else {
        let fd = unsafe { libc::dup(2) };
        if fd < 0 {
            if let Some(p) = &env_tmp {
                let _ = std::fs::remove_file(p);
            }
            return Err(io::Error::last_os_error()).context("duplicating stderr for inner restore");
        }
        // SAFETY: fresh dup that we own; `OwnedFd` closes it on
        // every parent path (success and failure).
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    // SAFETY: fork before any threads exist (the supervisor starts
    // them later); the child only execs systemd-run.
    let child = unsafe { libc::fork() };
    if child < 0 {
        drop(orig_stderr);
        if let Some(p) = &env_tmp {
            let _ = std::fs::remove_file(p);
        }
        return Err(io::Error::last_os_error()).context("fork limits launcher child");
    }
    if child == 0 {
        if let Some(rfd) = args.ready_fd {
            // SAFETY: close caller's ready_fd in child before exec systemd-run so inner supervisor does not inherit it.
            unsafe { libc::close(rfd) };
        }
        // Child: exec systemd-run --scope. Close the read end;
        // keep the write end (non-CLOEXEC by design). The lock fd
        // is inherited (no CLOEXEC) so the supervisor holds it;
        // the parent drops its copy after the handshake.
        //
        // Gate B2 (second round): detach semantics live HERE, in
        // the forked child, not in the launcher parent (the plan's
        // fork+setsid child is the one exec'd under systemd-run).
        // The parent keeps its stdio and prints the ready line.
        if args.detach {
            // SAFETY: setsid in the forked child (fails EPERM when
            // the forked child is already a process-group leader;
            // that cannot happen here — a freshly forked child
            // inherits the parent's group and is never its leader
            // unless the parent was. Tolerate EPERM either way.)
            unsafe { libc::setsid() };
            // Fd-ownership review: `close_all_except` closes
            // every fd >= 3 not in `keep` (close_range from 3).
            // The two pipe read ends are NOT in `keep`, so they are
            // already closed by that call. Dropping their OwnedFds
            // BEFORE it is the correct order: the drop closes
            // them normally and close_all_except then finds
            // nothing to do. No `mem::forget`, no second close.
            drop(hs_read);
            drop(err_read);
            // The lock fd is kept open across this close: `lock`
            // is the supervisor's hold on the per-id lock. The
            // caller's --ready-fd was closed above in the child so
            // the inner supervisor does not inherit it; the parent
            // launcher relays readiness to it.
            let mut keep: Vec<i32> = vec![
                hs_write.as_raw_fd(),
                lock.as_raw_fd(),
                err_write.as_raw_fd(),
            ];
            if let Some(os) = &orig_stderr {
                keep.push(os.as_raw_fd());
            }
            sys::close_all_except(&keep);
            // SAFETY: fds 0-2 reopened from /dev/null (same as
            // run_detached's fork child). Never clobbers a kept
            // fd >= 3: only 0, 1, 2 are closed here, and every
            // OwnedFd above is >= 3 because the launcher opened
            // fds with 0/1/2 already taken (dup(2) of a closed
            // fd 2 fails earlier, before fork).
            unsafe {
                let _ = libc::close(0);
                let _ = libc::close(1);
                let _ = libc::close(2);
                let r = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if r >= 0 {
                    if r != 0 {
                        libc::dup2(r, 0);
                        libc::close(r);
                    }
                    let w = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                    if w >= 0 && w != 1 {
                        libc::dup2(w, 1);
                        libc::close(w);
                    }
                    let w2 = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                    if w2 >= 0 && w2 != 2 {
                        libc::dup2(w2, 2);
                        libc::close(w2);
                    }
                }
            }
        } else {
            // Foreground: drop the read ends normally (the
            // supervisor inherits them and must not hold our
            // launcher's pipes).
            drop(hs_read);
            drop(err_read);
        }
        // systemd-run's stderr is captured into a spool *pipe*
        // only while startup is in flight (the handshake read
        // end was closed by the detach branch or the foreground
        // else-branch above).
        // SAFETY: dup2 the spool write end onto fd 2. The high
        // copy is then forgotten: exec replaces our image, and
        // if exec fails we `_exit` — no destructor runs either way.
        unsafe {
            if err_write.as_raw_fd() != 2 {
                libc::dup2(err_write.as_raw_fd(), 2);
            }
        }
        std::mem::forget(err_write);
        let unit_arg = format!("--unit={unit}");
        let self_exe_s = self_exe.to_string_lossy().into_owned();
        let c_strings: Vec<std::ffi::CString> = [
            systemd_run.as_os_str().as_encoded_bytes().to_vec(),
            b"--user".to_vec(),
            b"--scope".to_vec(),
            b"-p".to_vec(),
            b"Delegate=yes".to_vec(),
            b"--quiet".to_vec(),
            unit_arg.into_bytes(),
            b"--".to_vec(),
            self_exe_s.clone().into_bytes(),
            b"__supervisor-inner".to_vec(),
            b"--args-json".to_vec(),
            args_json.clone().into_bytes(),
            b"--session-id".to_vec(),
            id.clone().into_bytes(),
            b"--ready-fd".to_vec(),
            hs_write.as_raw_fd().to_string().into_bytes(),
            b"--orig-stderr-fd".to_vec(),
            orig_stderr.as_ref().map_or_else(
                || b"-1".to_vec(),
                |os| os.as_raw_fd().to_string().into_bytes(),
            ),
            b"--verbose".to_vec(),
            verbose.to_string().into_bytes(),
        ]
        .iter()
        .map(|b| {
            std::ffi::CString::new(b.clone())
                .unwrap_or_else(|_| std::ffi::CString::new("").unwrap())
        })
        .collect();
        let ptrs: Vec<*const libc::c_char> = c_strings
            .iter()
            .map(|c| c.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        // SAFETY: execv with a fully-built argv; never returns on success.
        unsafe { libc::execv(c_strings[0].as_ptr(), ptrs.as_ptr()) };
        // exec failed: report through the handshake pipe, exit 127
        // (the parent maps a pre-ready exit to 125).
        let msg = format!(
            "error {}: exec systemd-run failed: {}\n",
            crate::limits::E_LIMITS_UNAVAILABLE,
            io::Error::last_os_error()
        );
        // SAFETY: plain write on our own fd.
        unsafe { libc::write(hs_write.as_raw_fd(), msg.as_ptr() as *const _, msg.len()) };
        unsafe { libc::_exit(127) };
    }
    drop(hs_write);
    // Parent: read exactly one handshake line ("ready" or "error …").
    // The parent never closes `orig_stderr` early: the `OwnedFd`
    // drops it on every exit path below (the inner supervisor owns
    // its inherited copy).
    let line = read_line_from(&hs_read, args.limits_start_timeout);
    drop(hs_read);
    let first = line.lines().next().unwrap_or("").trim().to_owned();
    // The user's own --ready-fd (if any) is forwarded on success:
    // the handshake fd *is* the inner supervisor's ready fd
    // (plan §3); the launcher relays readiness to the caller's fd.
    // The inner supervisor writes `ready <id>` (report_ready);
    // accept exactly that form (or the bare word).
    let ready = first == "ready" || first.starts_with("ready ");
    if ready {
        if let Some(rfd) = args.ready_fd {
            // SAFETY: plain write on caller's fd and close immediately so reader observes EOF.
            unsafe {
                let _ = libc::write(rfd, b"ready\n".as_ptr() as *const _, 6);
                let _ = libc::close(rfd);
            }
        }
        // The env file has been consumed by the inner supervisor
        // (it reads --env-file during its startup, before ready).
        if let Some(p) = &env_tmp {
            let _ = std::fs::remove_file(p);
        }
        drop(lock);
        if args.detach {
            // The scope keeps the supervisor alive; the parent
            // exits 0 (run --detach semantics preserved) after
            // printing the same ready object the detached path
            // prints (hisn-run/v1 on --json, else "<id> <name> ready").
            if args.json {
                println!("{}", run_ready_json(&id, args.name.as_deref()));
            } else {
                let name = args.name.as_deref().unwrap_or("-");
                println!("{id} {name} ready");
            }
            return Ok(0);
        }
        // Foreground: stay as the scope's supervisor. The child
        // is in this process group, so terminal signals reach it
        // anyway; we additionally forward SIGINT/SIGTERM/SIGHUP
        // as a backstop, and exit with the child's status
        // (exit 37 propagates — probe3).
        return wait_child_forwarding(child);
    }
    if let Some(p) = &env_tmp {
        let _ = std::fs::remove_file(p);
    }
    if let Some(rfd) = args.ready_fd {
        // SAFETY: close caller's ready_fd on failure/timeout so caller observes EOF.
        unsafe { libc::close(rfd) };
    }
    // Handshake error, or EOF (child exited before ready) — or no
    // line at all (timeout or read error). The launcher KEEPS the
    // per-id lock until after the cleanup below: releasing it
    // before `cleanup_failed_start`/`kill` would let a concurrent
    // starter of the same id create its scope just in time for
    // this launcher to stop it. `err_write` is dropped here so
    // the spool reader below sees EOF promptly.
    drop(err_write);
    if line.is_empty() {
        crate::limits::cleanup_failed_start(&unit);
    }
    // SAFETY: signal our own child.
    unsafe {
        libc::kill(child, libc::SIGKILL);
        // Blocking reap with EINTR retry: the child was SIGKILLed
        // above, so it dies; waitpid reaps it rather than leaving
        // a zombie. (The WNOHANG call that used to follow could
        // not reap a child that needed a scheduler tick to die.)
        let mut st: libc::c_int = 0;
        loop {
            let r = libc::waitpid(child, &mut st, 0);
            if r == child {
                break;
            }
            if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }
    drop(lock);
    let _detail = drain_first_line(&err_read);
    drop(err_read);
    if first.starts_with("error") {
        // Gate B2 (second round): keep the spooled detail even on
        // handshake errors (the old code discarded it, losing the
        // systemd-run diagnostic on the error path).
        return Err(anyhow!(
            "{first}{}",
            match _detail {
                Some(d) => format!(" ({d})"),
                None => String::new(),
            }
        ));
    }
    Err(anyhow!(
        "{}: systemd-run exited before the session was ready{}",
        crate::limits::E_LIMITS_UNAVAILABLE,
        match _detail {
            Some(d) => format!(": {d}"),
            None => String::new(),
        }
    ))
}

/// Read one line from `fd` (bounded by `timeout_secs`); `""` on
/// EOF/error/timeout. The fd stays owned by the caller (we only
/// read). Gate B2 (second round): the handshake reader used to
/// block forever — a hung inner start hung the launcher, and
/// SIGCHLD did not interrupt the read. poll() with a deadline
/// bounds it.
fn read_line_from(fd: &OwnedFd, timeout_secs: u64) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        // `.max(1)`: the last millisecond must not become a
        // 0-timeout busy-spin (fd-ownership review).
        let ms = (deadline - now).as_millis().clamp(1, 1000) as libc::c_int;
        let mut p = [libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: poll on our own fd.
        let r = unsafe { libc::poll(p.as_mut_ptr(), 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                break;
            }
            continue;
        }
        if r == 0 {
            continue; // timeout slice; re-check deadline
        }
        // SAFETY: read on our own fd. EINTR retries (signals
        // must not masquerade as EOF); any other error or a
        // real EOF ends the read.
        let n = unsafe { libc::read(fd.as_raw_fd(), tmp.as_mut_ptr() as *mut _, tmp.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n as usize]);
        if buf.contains(&b'\n') {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Drain the first line (bounded 512 B, non-blocking) from a
/// pipe whose write end is held by a dying child. Used for the
/// systemd-run stderr spool: `None` when empty. The fd is set
/// non-blocking only for this read.
fn drain_first_line(fd: &OwnedFd) -> Option<String> {
    // SAFETY: fcntl on our own fd.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut buf = [0u8; 512];
    // SAFETY: read on our own fd.
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
    if n <= 0 {
        return None;
    }
    let line = String::from_utf8_lossy(&buf[..n as usize])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if line.is_empty() {
        None
    } else {
        // Bound the detail (systemd-run diagnostics are short).
        // Gate B2 (second round): truncate on a char boundary or
        // a multibyte character at byte 197 panics
        // String::truncate — on the very path that reports
        // failures.
        let mut s = line;
        if s.len() > 200 {
            s.truncate(s.floor_char_boundary(197));
            s.push_str("...");
        }
        Some(s)
    }
}

/// Foreground-launcher wait: forward SIGINT/SIGTERM/SIGHUP to the
/// `systemd-run` child and exit with its status (plan §3).
fn wait_child_forwarding(child: libc::pid_t) -> Result<i32> {
    // 0.7.0 Gate B2: SIGCHLD must be in the install/block set,
    // otherwise a child that exits on its own never wakes the
    // launcher out of sigsuspend (the hang-all-weekend bug). When
    // SIGCHLD is the only pending signal, do not forward it (the
    // waitpid at the loop head reaps).
    let sigs = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGCHLD];
    sig::install(&sigs).context("installing signal forwarding")?;
    let old = sig::block(&sigs).context("blocking signals for forwarding")?;
    loop {
        let mut st = 0;
        // SAFETY: waitpid on our own child, non-blocking.
        let w = unsafe { libc::waitpid(child, &mut st, libc::WNOHANG) };
        if w == child {
            sig::restore_mask(&old);
            if libc::WIFEXITED(st) {
                return Ok(libc::WEXITSTATUS(st));
            }
            if libc::WIFSIGNALED(st) {
                return Ok(128 + libc::WTERMSIG(st));
            }
            return Ok(1);
        }
        if w < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ECHILD) {
                sig::restore_mask(&old);
                return Ok(1);
            }
            if e.raw_os_error() != Some(libc::EINTR) {
                sig::restore_mask(&old);
                return Err(e).context("waiting for systemd-run");
            }
        }
        // Sleep until a forwarded signal arrives (or the child
        // exits: SIGCHLD wakes us and the waitpid above reaps).
        sig::wait(&old);
        for s in sig::take_pending() {
            if s == libc::SIGCHLD {
                continue; // handled by waitpid, never forwarded
            }
            // SAFETY: kill(2) on our own child; ESRCH is ignored.
            unsafe { libc::kill(child, s) };
        }
    }
}

/// Print RISK lines to stderr (one per widening capability), unless
/// `--quiet-risk`. Also prints "RISK: none" at -v when there are none.
fn print_risk_lines(risk_entries: &[profile::RiskEntry], verbose: u8) {
    let lines = profile::format_risk_lines(risk_entries);
    for line in &lines {
        eprintln!("{line}");
    }
    if lines.is_empty() && verbose > 0 {
        eprintln!("RISK: none");
    }
}

/// Fork a supervisor for a `--detach` session, wait for readiness, print the
/// ready line, and return without waiting for the session to end.
fn run_detached(
    args: RunArgs,
    allow_host_abstract: bool,
    verbose: u8,
    prepared: Prepared,
) -> Result<i32> {
    // 0.7.0 Gate B2: the profile was loaded once, in `run`, before
    // this call (single load per process, F6). RISK lines are
    // printed here in the parent before forking: the child's
    // stderr is /dev/null (closed by close_all_except + reopen)
    // until redirect_stdio_to_log replaces it with supervisor.log,
    // so RISK lines printed in the child would never reach the
    // parent's caller.
    if !args.quiet_risk {
        print_risk_lines(&prepared.risk_entries, verbose);
    }

    let prepared = Some(prepared);

    // A pipe the child writes to when it is ready (the control socket accepts);
    // errors before readiness are reported through it too.
    let (read_fd, write_fd) = pipe_cloexec()?;
    // The child echoes the session id it created in its ready line (which may
    // be random when --session-id is absent), so the parent does not need to
    // resolve it.

    // SAFETY: fork before any threads exist (the supervisor starts them later).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error()).context("fork supervisor");
    }
    if pid == 0 {
        // Child: become a session leader, detach from the terminal. The child
        // runs the supervisor; it redirects its own stdio to the session log
        // once the session dir exists and reports readiness on `write_fd`.
        drop(read_fd);
        // SAFETY: setsid in the forked child.
        unsafe { libc::setsid() };
        // Close every inherited fd except the ready pipe write end. Without
        // this the child keeps the parent's stdout/stderr pipe ends open for
        // the session's lifetime, so a parent that holds those pipes (e.g.
        // Wakil's exec) never sees EOF ("WaitDelay expired before I/O
        // complete"). Fds 0–2 (the parent's stdin/stdout/stderr) are reopened
        // from /dev/null so eprintln! works before redirect_stdio_to_log
        // replaces them with supervisor.log. If --ready-fd N is also passed,
        // keep that fd too (run_session writes to it later).
        let mut keep = vec![write_fd.as_raw_fd()];
        if let Some(rfd) = args.ready_fd {
            keep.push(rfd);
        }
        sys::close_all_except(&keep);
        // Reopen fds 0–2 from /dev/null: close_all_except left them as the
        // inherited parent pipes (it starts at 3).
        // SAFETY: close and reopen 0/1/2 from /dev/null. This is the fork
        // child, before threads.
        unsafe {
            let _ = libc::close(0);
            let _ = libc::close(1);
            let _ = libc::close(2);
            let r = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            if r > 0 {
                libc::dup2(r, 0);
                libc::close(r);
            }
            let w = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            if w >= 0 {
                if w != 1 {
                    libc::dup2(w, 1);
                    libc::close(w);
                }
                let w2 = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                if w2 >= 0 && w2 != 2 {
                    libc::dup2(w2, 2);
                    libc::close(w2);
                }
            }
        }
        let code = match run_supervisor_with_ready(
            args,
            allow_host_abstract,
            verbose,
            prepared,
            Some(write_fd),
        ) {
            Ok(c) => c,
            Err(e) => {
                // The child has no ready channel contract beyond writing; the
                // parent already holds the error via EOF if this fails early.
                eprintln!("hisn: {e:#}");
                EXIT_START_FAILED
            }
        };
        // SAFETY: _exit ends the child without running the parent's atexit.
        unsafe { libc::_exit(code.clamp(0, 255)) };
    }
    // Parent: close the write end so the read end sees EOF if the child dies.
    drop(write_fd);
    if let Some(rfd) = args.ready_fd {
        // SAFETY: parent drops its copy of ready_fd so only the child holds it.
        unsafe { libc::close(rfd) };
    }
    // Read exactly the first line ("ready <id>" or "error ..."): the child may
    // keep the pipe open for its lifetime, so reading to EOF would block.
    let report = {
        use std::io::BufRead;
        // SAFETY: read_fd is a fresh read end we own.
        let f = unsafe { std::fs::File::from_raw_fd(read_fd.into_raw_fd()) };
        let mut line = String::new();
        let _ = std::io::BufReader::new(f).read_line(&mut line);
        line
    };
    // Reap the child if it exited (a failed start).
    let mut status = 0;
    // SAFETY: waitpid on our own child, non-blocking.
    let reaped = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    let exited = reaped == pid;
    match parse_ready_report(report.trim_end()) {
        ReadyReport::Ready(id) => {
            let name = args.name.as_deref().unwrap_or("-");
            if args.json {
                println!("{}", run_ready_json(&id, args.name.as_deref()));
            } else {
                println!("{id} {name} ready");
            }
            return Ok(0);
        }
        ReadyReport::Error(msg) if args.json => {
            let m = if msg.is_empty() {
                "session failed to start (supervisor exited before reporting)".to_owned()
            } else {
                format!("session failed to start: {msg}")
            };
            eprintln!(
                "{}",
                json!({"schema": "hisn-error/v1", "code": "E_START_FAILED", "message": m})
            );
        }
        ReadyReport::Error(msg) => {
            if msg.is_empty() {
                eprintln!("hisn: session failed to start (supervisor exited before reporting)");
            } else {
                eprintln!("hisn: session failed to start: {msg}");
            }
        }
    }
    if !exited {
        // Still alive but never reported readiness: kill it so a half-started
        // session does not linger.
        // SAFETY: kill on our own child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        // SAFETY: reap our own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
    }
    Ok(start_failure_exit())
}

/// The `hisn-run/v1` object a detached `run --json` prints once ready.
fn run_ready_json(id: &str, name: Option<&str>) -> Value {
    json!({"schema": "hisn-run/v1", "id": id, "name": name, "state": "ready"})
}

/// The exit status of a detached `run` that did not reach "ready". Every
/// start failure, however it arrives, is [`EXIT_START_FAILED`]: this is the
/// single place the parent maps a failed start to a status (0.4.1 R1). Pure;
/// unit-tested over each start-failure kind.
fn start_failure_exit() -> i32 {
    EXIT_START_FAILED
}

/// The first line the detached child writes on the ready pipe.
#[derive(Debug, PartialEq, Eq)]
enum ReadyReport {
    /// The session id (the child echoes the id it created).
    Ready(String),
    /// A start failure's message (possibly empty).
    Error(String),
}

/// Parse the first line the detached child writes. Pure; unit-tested.
fn parse_ready_report(line: &str) -> ReadyReport {
    if let Some(id) = line.strip_prefix("ready ") {
        ReadyReport::Ready(id.trim().to_owned())
    } else if let Some(msg) = line.strip_prefix("error ") {
        ReadyReport::Error(msg.trim().to_owned())
    } else if line.is_empty() {
        ReadyReport::Error(String::new())
    } else {
        ReadyReport::Error(line.to_owned())
    }
}

fn run_supervisor(
    args: RunArgs,
    allow_host_abstract: bool,
    verbose: u8,
    prepared: Prepared,
) -> Result<i32> {
    run_supervisor_with_ready(args, allow_host_abstract, verbose, Some(prepared), None)
}

/// The hidden `__supervisor-inner` entry (0.7.0, plan §3): the
/// supervisor runs inside the transient scope. The full `run`
/// arguments travel as `--args-json`; the session id is forced
/// to the launcher's; the handshake fd is the ready fd (the
/// existing `ready_fd` mechanism, reused). This process then
/// runs `run_supervisor_with_ready` exactly like a foreground
/// supervisor — `run_supervisor_inner` sees `prep.limits` and
/// performs the cgroup setup (plan §3).
pub fn run_inner(a: crate::cli::SupervisorInnerArgs) -> Result<i32> {
    let mut args: RunArgs =
        serde_json::from_str(&a.args_json).map_err(|e| anyhow!("invalid --args-json: {e}"))?;
    args.session_id = Some(a.session_id.clone());
    let allow = args.allow_host_abstract_sockets;
    // 0.7.0 Gate B2: the launcher already proved limits are
    // requested (it would not have exec'd us otherwise). The
    // inner supervisor re-reads the profile (the serialized
    // RunArgs is argv-visible by design — only the --env values
    // were redirected to a file; the plan's secret-safety rule
    // covers --env/--env-file only), but the REQUESTED-ness is
    // asserted here too: if the re-read document has no limits,
    // the launcher lied or the profile changed mid-flight, and
    // running unlimited inside the scope is the silent-drop
    // failure every 0.7.0 reviewer flagged. Fail closed (125).
    // The ready pipe must stay silent on early errors: instead
    // of returning (which makes the handshake EOF — launcher
    // reports "exited before ready", mislabeling non-limits
    // failures as E_LIMITS_UNAVAILABLE), route through
    // run_supervisor_with_ready. Since `prepared` here is
    // already computed, pass it through.
    let (uid, _gid, _username) = getids(a.verbose);
    // Fd validation FIRST (fd-ownership review): before any
    // error path runs. `ready_fd` must be an open fd >= 3, and
    // `orig_stderr_fd` must not alias it — otherwise the
    // stderr restore would close the handshake fd from under
    // its `OwnedFd`. Hand-invoked `__supervisor-inner` with a
    // bogus fd fails here, before any fd is wrapped.
    let fd_open = |fd: i32| fd >= 3 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
    if !fd_open(a.ready_fd) {
        return Err(anyhow!(
            "{}: invalid --ready-fd {} (must be an open fd >= 3)",
            crate::limits::E_LIMITS_UNAVAILABLE,
            a.ready_fd
        ));
    }
    if a.orig_stderr_fd >= 3 && !fd_open(a.orig_stderr_fd) {
        return Err(anyhow!(
            "{}: invalid --orig-stderr-fd {} (must be an open fd >= 3)",
            crate::limits::E_LIMITS_UNAVAILABLE,
            a.orig_stderr_fd
        ));
    }
    if a.orig_stderr_fd >= 3 && a.orig_stderr_fd == a.ready_fd {
        return Err(anyhow!(
            "{}: --orig-stderr-fd {} aliases --ready-fd",
            crate::limits::E_LIMITS_UNAVAILABLE,
            a.orig_stderr_fd
        ));
    }
    // Gate B2 (second round): only runs that pass the cgroup
    // and fd checks reach here; early failures are written to
    // the handshake pipe by run_supervisor_with_ready's dup
    // when we return them through it. But our early checks
    // happen BEFORE that call; write the error to the pipe
    // ourselves so the launcher fails closed with the real
    // message, not "exited before ready".
    let fail_early = |msg: String| -> Result<i32> {
        // SAFETY: write to our validated handshake fd.
        let line = format!("error {msg}\n");
        unsafe {
            libc::write(a.ready_fd, line.as_ptr() as *const _, line.len());
        }
        Err(anyhow!(msg))
    };
    let prepared = match prepare(&args, uid) {
        Ok(p) => p,
        Err(e) => return fail_early(format!("{e:#}")),
    };
    if !prepared.limits.is_requested() {
        return fail_early(format!(
            "{}: limits disappeared between the launcher and the inner supervisor (profile changed?); refusing to run unlimited inside the scope",
            crate::limits::E_LIMITS_UNAVAILABLE
        ));
    }
    // 0.7.0 Gate B2: this hidden entry must only run inside the
    // hisn-<id>.scope cgroup the launcher created for this
    // session. A hand-invoked `__supervisor-inner` outside any
    // scope (or in some other scope) would run setup_scope
    // against the wrong subtree. Verify the own cgroup path's
    // final component is `hisn-<session_id>.scope` (Gate B2 round
    // 2: a plain suffix match would let `foo-hisn-<id>.scope`
    // pass).
    let own_sub = crate::limits::own_cgroup_subpath().unwrap_or_default();
    let expected_last = format!("hisn-{}.scope", a.session_id);
    let last_is_expected = own_sub
        .rsplit('/')
        .next()
        .is_some_and(|last| last == expected_last);
    if !last_is_expected {
        return fail_early(format!(
            "{}: __supervisor-inner must run inside its own hisn-{}.scope cgroup (own cgroup: {own_sub:?})",
            crate::limits::E_LIMITS_UNAVAILABLE,
            a.session_id
        ));
    }
    // SAFETY: the fd number was validated open above and came
    // from the launcher through two execs; it is the handshake
    // pipe write end. We take ownership so it closes when the
    // supervisor exits.
    let ready_fd = unsafe { OwnedFd::from_raw_fd(a.ready_fd) };
    // Gate B2 (second round): restore the caller's real stderr
    // onto fd 2 (the launcher dup'ed it before replacing fd 2 with
    // the stderr spool). Foreground sessions write RISK lines
    // and command stderr there; detached sessions get
    // report_ready's redirect to supervisor.log afterwards.
    if a.orig_stderr_fd >= 3 {
        // SAFETY: dup2 of our own inherited fds.
        unsafe {
            if libc::dup2(a.orig_stderr_fd, 2) >= 0 {
                libc::close(a.orig_stderr_fd);
            }
        }
    }
    run_supervisor_with_ready(args, allow, a.verbose, Some(prepared), Some(ready_fd))
}

/// A CLOEXEC pipe as `(read, write)`.
fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: pipe2 writes two descriptors into the array we own.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both are fresh descriptors owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// 0.4.1 step 4: point the (detached) supervisor's stdout and stderr at
/// `<session-dir>/supervisor.log`, mode 0600, so it has somewhere to write
/// once the parent has returned. The file is opened by the supervisor (owner
/// uid) with O_NOFOLLOW|O_CREAT|O_APPEND and dup2'ed over fds 1 and 2.
fn redirect_stdio_to_log(session_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let log_path = session_dir.join("supervisor.log");
    let f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&log_path)?;
    let fd = f.as_raw_fd();
    // SAFETY: dup2 onto our own stdout/stderr; both target fds are valid.
    if unsafe { libc::dup2(fd, 1) } < 0 || unsafe { libc::dup2(fd, 2) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The child side of [`run_detached`]: report a start failure through the ready
/// pipe so the parent can print it, then run the supervisor body.
fn run_supervisor_with_ready(
    args: RunArgs,
    allow_host_abstract: bool,
    verbose: u8,
    prepared: Option<Prepared>,
    ready_fd: Option<OwnedFd>,
) -> Result<i32> {
    // Dup the fd so the error path can write to it without consuming the
    // OwnedFd (which is moved into run_supervisor_inner). The dup is closed
    // here on both paths: on error after writing, on success after the
    // supervisor returns (it already dropped the original via `drop(fd)`).
    let fd_for_error = ready_fd.as_ref().map(|f| {
        // SAFETY: duplicate the fd; the dup is closed below on both paths.
        unsafe { libc::dup(f.as_raw_fd()) }
    });
    let r = run_supervisor_inner(args, allow_host_abstract, verbose, prepared, ready_fd);
    if let (Err(e), Some(dup)) = (&r, fd_for_error)
        && dup >= 0
    {
        use std::io::Write;
        // SAFETY: the dup is a fresh descriptor we own; from_raw_fd takes
        // ownership and File::drop closes it after the write.
        let mut f = unsafe { std::fs::File::from_raw_fd(dup) };
        let _ = writeln!(f, "error {e:#}");
        // File::drop closes the fd (from_raw_fd took ownership).
    } else if let Some(dup) = fd_for_error
        && dup >= 0
    {
        // Success path: the supervisor already closed the original via
        // `drop(fd)`. Close the dup so the pipe reaches EOF.
        // SAFETY: the dup is a valid fd we own.
        unsafe { libc::close(dup) };
    }
    r
}

/// Validate `--profile`, `$HISN_PROFILES`, or `--policy` against process cwd,
/// session cwd, rw grants, `mounts.rw`, and persistent home (`E_PROFILE_UNTRUSTED`).
pub(crate) fn check_prepared_trust(prep: &Prepared) -> Result<()> {
    let Some((ref path, source)) = prep.profile_origin else {
        return Ok(());
    };
    let mut rw_paths: Vec<PathBuf> = prep
        .grants
        .iter()
        .filter(|(_, m)| *m == Mode::Rw)
        .map(|(p, _)| PathBuf::from(p))
        .collect();
    rw_paths.extend(prep.policy.rw.iter().cloned());
    if let crate::policy::Home::Path(ref p) = prep.policy.home {
        rw_paths.push(p.clone());
    }
    let rw_refs: Vec<&Path> = rw_paths.iter().map(PathBuf::as_path).collect();
    profile::check_profile_trust(path, source, &prep.policy.cwd, &rw_refs)
        .map_err(anyhow::Error::msg)
}

fn run_supervisor_inner(
    args: RunArgs,
    allow_host_abstract: bool,
    verbose: u8,
    prepared: Option<Prepared>,
    ready_fd: Option<OwnedFd>,
) -> Result<i32> {
    let (uid, gid, username) = getids(verbose);
    // A detached start prepared the policy before fork (single load); reuse
    // it. Any other start prepares here. Either way the document is loaded
    // at most once per process.
    let prep = match prepared {
        Some(p) => p,
        None => prepare(&args, uid)?,
    };
    check_prepared_trust(&prep)?;
    let policy = prep.policy;
    let risk_entries = prep.risk_entries;
    if !args.grants.iter().all(|g| !g.is_empty()) {
        bail!("empty --grant");
    }

    // Profile/policy trust was checked above via `check_prepared_trust(&prep)?`.

    // Risk labels were computed in `prepare` from the same document as the
    // applied policy (single load); they are carried in `risk_entries`.

    // Print RISK lines on start (one per widening capability), unless --quiet-risk.
    // Under --detach the parent prints them before forking (the child's stderr
    // is /dev/null until redirect_stdio_to_log), so skip here in that case.
    if !args.quiet_risk && !args.detach {
        print_risk_lines(&risk_entries, verbose);
    }

    // Preflight: fail early with a readable report instead of an EPERM.
    // The open-mode Landlock-net item is Warn-only in the report (see
    // check.rs), but open mode still fails closed at session start in
    // check_landlock_net_abi; the report is additionally strict for
    // open mode there.
    let report = crate::check::run_checks();
    if !report.ok() {
        bail!("this host cannot run hisn sessions:\n{}", report.render());
    }
    mountinfo_check(&policy, &prep.roots)?;

    // 0.7.1 (ADR 0025): GPU device checks — BEFORE the session
    // dir, registry name and tmp dir below are created, in a
    // fixed order, each a named step in the error:
    //   1. /dev/kfd exists and is a char device
    //   2. each requested renderD node exists and is a char device
    //   3. the calling user can open each read-write
    // (access(R_OK|W_OK) — never group names). Fail-closed:
    // E_GPU_UNAVAILABLE (exit 125), never a session without the GPU.
    let gpu_devices: Vec<String> = match &prep.gpu {
        Some(req) => crate::gpu::check_gpu_devices(req)
            .map_err(|e| anyhow!("{}: {}", crate::gpu::E_GPU_UNAVAILABLE, e))?,
        None => Vec::new(),
    };

    let facts = HostFacts::probe(&policy, uid, gid, &username);
    let absent_masks = mounts::absent_writable_masks(&policy, &facts);
    if !absent_masks.is_empty() {
        let joined: Vec<String> = absent_masks
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        if policy.strict_masks {
            bail!(
                "E_MASK_ABSENT: masked path(s) under writable trees do not exist on host: {}",
                joined.join(", ")
            );
        } else if !args.quiet_risk {
            eprintln!(
                "hisn: warning: masked path(s) absent under writable trees (cannot be bind-masked without mutating host; sandbox may create them): {}",
                joined.join(", ")
            );
        }
    }
    // Only rw initial grants need a pre-created directory (Landlock anchors a
    // write rule on an existing inode). ro grants are created by the helper and
    // removed again on revoke, so a revoked ro path is ENOENT again.
    let grant_dirs: Vec<PathBuf> = prep
        .grants
        .iter()
        .filter(|(_, m)| *m == Mode::Rw)
        .map(|(p, _)| PathBuf::from(p))
        .collect();
    // Block 3 (verdict b): read-only GPU sysfs binds, resolved
    // from the host sysfs against the already-checked node names
    // (derived from `gpu_devices`, never re-enumerated: a hotplug
    // between the device check and sysfs resolution must not
    // diverge `/dev` and `/sys`). Fail-closed as
    // E_GPU_UNAVAILABLE, before any session state.
    let gpu_sysfs: Vec<crate::gpu::SysfsBind> = match &prep.gpu {
        Some(req) => {
            let nodes: Vec<String> = gpu_devices
                .iter()
                .filter_map(|n| n.strip_prefix("dri/").map(|s| s.to_string()))
                .collect();
            crate::gpu::resolve_sysfs_binds(req, &nodes)
                .map_err(|e| anyhow!("{}: {}", crate::gpu::E_GPU_UNAVAILABLE, e))?
        }
        None => Vec::new(),
    };
    let plan = mounts::plan_with_sysfs(&policy, &facts, &grant_dirs, &gpu_devices, &gpu_sysfs)
        .context("mount plan")?;

    let id = match &args.session_id {
        Some(i) if is_valid_session_id(i) => i.clone(),
        Some(i) => bail!("invalid session id {i:?}"),
        None => session::random_id()?,
    };
    let root = session::pick_root(&prep.roots);
    // Handle a stale session dir for the same id: remove it and proceed.
    // A live dir is still an error (E_EXISTS).
    let dir_path = root.join(&id);
    if dir_path.is_dir() {
        if session::is_stale(&dir_path) {
            if let Err(e) = session::remove_safe(&dir_path, uid) {
                tracing::warn!("stale session {id}: removal refused: {e}");
                bail!("session {id} exists and cannot be removed: {e}");
            }
            tracing::info!("stale session {id}: removed");
        } else {
            bail!("session {id} already exists");
        }
    }
    // 0.4.0 step 1b: reserve the name (per-user registry, /tmp root), build
    // the session in `.tmp-<id>`, then publish it with one rename. A failure
    // before publication removes the tmp dir and releases the name.
    let reg_root = crate::registry::registry_root(uid);
    let name = args.name.clone();
    if let Some(n) = &name {
        let _lock = crate::registry::Lock::take(&reg_root, uid)?;
        crate::registry::reserve(&reg_root, &prep.roots, n, &id).map_err(anyhow::Error::from)?;
    }
    let tmp = match SessionDir::create_tmp(&root, uid, &id) {
        Ok(t) => t,
        Err(e) => {
            if let Some(n) = &name {
                let _lock = crate::registry::Lock::take(&reg_root, uid)?;
                let _ = crate::registry::release(&reg_root, n, &id);
            }
            return Err(e.into());
        }
    };
    let owner = sessionmeta::Owner {
        uid,
        label: crate::session::local_label(),
        client_id: String::new(),
        extra: std::collections::BTreeMap::new(),
    };
    // 0.4.0 step 4: parse --env K=V as the session env snapshot. Computed
    // names (HOME, USER, LOGNAME, cache vars) are refused at run with the
    // same error exec gives. Secret-looking values are stored on disk as
    // "<redacted>"; the real values go into the exec base_env.
    // 0.4.1 step 6: --env-file PATH adds KEY=VALUE lines (validated the same
    // way); it is the documented way to pass secret-shaped values, since they
    // never appear in /proc/<pid>/cmdline.
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    for pair in &args.env {
        match pair.split_once('=') {
            Some((k, v)) if !k.is_empty() => env_pairs.push((k.to_owned(), v.to_owned())),
            _ => bail!("--env {pair:?}: expected K=V"),
        }
    }
    for path in &args.env_files {
        let body = std::fs::read_to_string(path)
            .with_context(|| format!("--env-file {}", path.display()))?;
        let pairs = crate::cli::parse_env_file(&body)
            .map_err(|e| anyhow!("--env-file {}: {e}", path.display()))?;
        env_pairs.extend(pairs);
    }
    let mut declared_env: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut declared_env_disk: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (k, v) in env_pairs {
        if crate::env::is_computed(&k) {
            bail!("--env {k}: computed name (HOME, USER, LOGNAME, cache vars) cannot be declared");
        }
        declared_env.insert(k.clone(), v.clone());
        if crate::env::looks_secret(&k) {
            declared_env_disk.insert(k, "<redacted>".into());
        } else {
            declared_env_disk.insert(k, v);
        }
    }
    let incarnation = execlog::new_incarnation();
    let prepared = (|| -> Result<()> {
        if let Some(n) = &name {
            crate::registry::write_name_file(&tmp.path, n)?;
        }
        let mut meta = sessionmeta::SessionMeta::new(
            &id,
            name.as_deref(),
            owner,
            &policy.cwd.to_string_lossy(),
            match policy.network {
                Network::None => "none",
                Network::Host => "host",
                Network::Open => "open",
            },
        );
        meta.incarnation = Some(incarnation.clone());
        meta.env_declared = declared_env_disk.clone();
        // 0.5.0 (A1): record the supervisor's own version (information only)
        // and its protocol revision (the number the CLI actually compares)
        // at creation, so the CLI can gate new fields/ops for still-running
        // old sessions.
        meta.hisn_version = Some(sessionmeta::HISN_VERSION.to_owned());
        meta.protocol_revision = Some(sessionmeta::PROTOCOL_REVISION);
        // 0.5.0 (B1): the workspace this session belongs to. Derived from the
        // canonical cwd (policy.cwd is already canonicalised by `resolve`),
        // or the --workspace override. The dir is created here (0700, never
        // inside the working tree) so a detached supervisor finds it.
        meta.workspace = Some(workspace::WorkspaceRef {
            id: workspace_id_for(policy.cwd.clone(), args.workspace.as_deref()),
            name: workspace_name_for(policy.cwd.clone(), args.workspace.as_deref()),
        });
        let ws_dir = workspace::workspace_dir(&meta.workspace.as_ref().unwrap().id);
        // Not fatal (rule 5 / the failure-handling rule): a journal that
        // cannot be created must not take down the session. A warning is
        // printed and the journal's validated `ensure_workspace` call on
        // first append is the backstop.
        if let Err(e) = workspace::ensure_workspace(&ws_dir) {
            eprintln!(
                "hisn: warning: cannot create workspace dir {}: {e}",
                ws_dir.display()
            );
        }
        // 0.4.1 step 3: record the rootfs (name or path as given) so `ls`
        // shows it whether it came from a profile name or a path.
        meta.rootfs = prep.rootfs_display.clone();
        if let Some(timeout) = policy.idle_timeout_s {
            meta.lease = Some(sessionmeta::Lease {
                idle_timeout_s: Some(timeout),
                last_activity: Some(session::rfc3339_now()),
                extra: std::collections::BTreeMap::new(),
            });
        }
        meta.write_to(&tmp.path)?;
        Ok(())
    })();
    if let Err(e) = prepared {
        tmp.remove();
        if let Some(n) = &name {
            let _lock = crate::registry::Lock::take(&reg_root, uid)?;
            let _ = crate::registry::release(&reg_root, n, &id);
        }
        return Err(e);
    }
    let idle_timeout_s = policy.idle_timeout_s;
    let sdir = tmp.publish(&root)?;
    let _ = sessionmeta::set_state(&sdir.path, sessionmeta::State::Running);
    // Bind the control socket NOW, before run_session's heavy
    // phases (namespaces, helpers): the dir is already visible to
    // `ls`, so a fresh client must be able to connect immediately.
    // A bind failure must flow through the same cleanup the
    // run_session failure path uses (keep-as-stopped/remove).
    let bind_result = bind_socket(&sdir.socket_path());
    let result = match bind_result {
        Ok(listener) => run_session(SessionStart {
            args: &args,
            policy,
            plan,
            initial: prep.grants,
            sdir: &sdir,
            roots: prep.roots,
            uid,
            gid,
            username: &facts.username,
            allow_host_abstract,
            verbose,
            risk_entries: &risk_entries,
            services: &prep.services,
            forwards: &prep.forwards,
            host_services: &prep.host_services,
            ssh: prep.ssh.as_ref(),
            session_id: &id,
            incarnation,
            declared_env: &declared_env,
            ready_fd,
            limits: prep.limits,
            gpu: prep.gpu.clone(),
            gpu_devices: gpu_devices.clone(),
            listener,
        }),
        Err(e) => Err(e),
    };
    // 0.4.0 step 5 / O3: keep the dir as stopped if the session was stopped
    // (hisn stop or idle expiry). Otherwise remove it (normal exit).
    let end = result.as_ref().ok().map(|e| {
        crate::lifecycle::end_of_session(
            &sdir.path,
            name.as_deref().unwrap_or(&id),
            idle_timeout_s,
            e.idle_expired_after,
            e.code,
        )
    });
    let keep = match &end {
        Some(e) => e.keep,
        // A failed start: unchanged — keep only a dir already `stopped`.
        None => {
            sessionmeta::read(&sdir.path).is_some_and(|m| m.state == sessionmeta::State::Stopped)
        }
    };
    if !keep {
        sdir.remove();
        // Release the name only when the dir was actually removed (a normal
        // end). A kept dir (stopped/crashed) holds its name until
        // `ls --prune` removes it and repairs the index (0.4.1 step 6).
        if let Some(n) = &name {
            let _lock = crate::registry::Lock::take(&reg_root, uid)?;
            let _ = crate::registry::release(&reg_root, n, &id);
        }
    } else if name.is_some()
        && sessionmeta::read(&sdir.path).is_some_and(|m| m.state == sessionmeta::State::Stopped)
    {
        // A cleanly stopped session releases its name immediately (the dir
        // and session.json are kept for inspection/restart); crashed or
        // failed sessions keep their name until pruned/killed. Best
        // effort: a release failure must not abort the end message or code.
        if let Err(e) = crate::registry::release_session_name(&reg_root, &sdir.path, &id, uid) {
            tracing::warn!("failed to release stopped session name for {id}: {e}");
        }
    }
    result?;
    let end = end.expect("end is computed for an Ok result");
    if let Some(m) = &end.message {
        eprintln!("{m}");
    }
    Ok(end.code)
}

/// How a session ended: the command's (or init's) code, and the idle time
/// when the idle timer stopped it.
struct SessionEnd {
    code: i32,
    idle_expired_after: Option<u64>,
}

/// The session's init as a [`crate::lifecycle::StopTarget`], held by a
/// pidfd opened while init is our unreaped child: once `relay_and_wait`
/// reaps it the pidfd refers to the dead process, so a reused pid is never
/// signalled. Without pidfd support (pre-5.3 kernels) it falls back to the
/// pid; init is then reaped only by `relay_and_wait`, after which the timer
/// thread is joined, so the window is the reap-to-exit-check gap.
struct InitTarget {
    pid: i32,
    pidfd: Option<OwnedFd>,
}

impl InitTarget {
    fn new(pid: i32) -> Self {
        Self {
            pid,
            pidfd: sys::pidfd_open(pid).ok(),
        }
    }
}

impl crate::lifecycle::StopTarget for InitTarget {
    fn signal(&self, sig: i32) -> std::result::Result<(), String> {
        match &self.pidfd {
            Some(fd) => {
                // SAFETY: plain syscall on our own pidfd.
                let r = unsafe {
                    libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), sig, 0usize, 0)
                };
                if r == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error().to_string())
                }
            }
            None => sys::kill(self.pid, sig).map_err(|e| e.to_string()),
        }
    }

    fn exited(&self) -> bool {
        // A zombie still "exists" for signal 0; it is reaped promptly by
        // relay_and_wait, so "exited" lags by at most one reap.
        match &self.pidfd {
            Some(fd) => !sys::pidfd_alive(fd.as_raw_fd()),
            // SAFETY: signal 0 only checks for existence.
            None => unsafe { libc::kill(self.pid, 0) != 0 },
        }
    }

    fn exit_fd(&self) -> Option<std::os::fd::RawFd> {
        // 0.4.1 step 2: a pidfd makes the idle-expiry stop wait event-driven.
        self.pidfd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd)
    }
}

impl crate::lifecycle::IdleSession for Shared {
    fn has_connected_clients(&self) -> bool {
        Shared::has_connected_clients(self)
    }

    fn has_running_execs(&self) -> bool {
        Shared::has_running_execs(self)
    }

    fn last_activity_secs(&self) -> i64 {
        Shared::last_activity_secs(self)
    }

    fn idle_snapshot(&self) -> (bool, bool, i64) {
        Shared::idle_snapshot(self)
    }

    fn audit_lease_expired(&self) {
        self.log("lease", "expired", None, None, Some("idle"), None);
    }
}

/// One input struct for [`run_session`], replacing its 19 parameters
/// (0.4.3): every field is one former parameter, in the former order.
struct SessionStart<'a> {
    args: &'a RunArgs,
    policy: ResolvedPolicy,
    plan: Vec<mounts::MountOp>,
    initial: Vec<(String, Mode)>,
    sdir: &'a SessionDir,
    roots: Vec<PathBuf>,
    uid: u32,
    gid: u32,
    username: &'a str,
    allow_host_abstract: bool,
    verbose: u8,
    risk_entries: &'a [profile::RiskEntry],
    services: &'a [profile::Service],
    forwards: &'a [profile::Forward],
    host_services: &'a [profile::HostService],
    ssh: Option<&'a profile::SshConfig>,
    session_id: &'a str,
    incarnation: String,
    declared_env: &'a std::collections::BTreeMap<String, String>,
    ready_fd: Option<OwnedFd>,
    /// 0.7.0: effective session limits (plan §5). `Limits::none()`
    /// when nothing was requested — then no cgroup work happens.
    limits: crate::limits::Limits,
    /// 0.7.1 (ADR 0025): effective GPU request (or `None`).
    /// The device checks already passed in `run`; this feeds
    /// the `gpu/attached` journal record + `gpu.json`.
    gpu: Option<crate::gpu::GpuRequest>,
    /// 0.7.1: the checked GPU device names bound into `/dev`
    /// (`kfd`, `dri/renderD…`). Empty when GPU is off.
    gpu_devices: Vec<String>,
    /// The control listener, bound as soon as the session dir is
    /// published (before namespaces/helpers are set up): `ls`
    /// lists the session the moment the dir appears, and a client
    /// that polls `ls` then connects immediately must not race
    /// `bind` later in startup. `connect()` succeeds once bound
    /// (backlog holds it until `serve` starts).
    listener: std::os::unix::net::UnixListener,
}

/// Early-exit cleanup for a started session (0.4.3): on drop, kills the
/// already-started host services and then init and reaps all of them — the
/// order the hand-copied early exits used. Disarmed on the success path
/// (after `relay_and_wait`), where the normal stop path owns cleanup.
///
/// The `Drop` impl never panics: kills and reaps ignore errors, and a reap
/// of an already-reaped pid is a no-op waitpid error.
struct SessionGuard {
    init_pid: i32,
    host_pids: Vec<i32>,
    armed: bool,
    /// 0.7.0: the session cgroup dirfd, if limits were applied.
    /// On abnormal teardown the guard writes `cgroup.kill` and
    /// polls `populated 0` before its kill/reap, so abnormal
    /// in-process teardown matches normal stop (plan §3).
    cgroup_session: Option<OwnedFd>,
}

impl SessionGuard {
    fn new(init_pid: i32) -> Self {
        Self {
            init_pid,
            host_pids: Vec::new(),
            armed: true,
            cgroup_session: None,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // 0.7.0: abnormal teardown — cgroup.kill + poll before
        // the kill/reap below (plan §3).
        if let Some(cg) = &self.cgroup_session {
            crate::limits::stop_cgroup(cg, self.init_pid);
        }
        for pid in &self.host_pids {
            // Host services run in their own process group (leader's pid is
            // the group id): kill the whole group, so children the service
            // spawned die with it on a failed start too. `killpg` tolerates
            // a group that is already gone; the direct kill covers the
            // leader if the group was never made. `killpg` is tried first:
            // a leader that already exited on its own still has its zombie
            // pinning the group id until reaped, so the group kill reaches
            // its children; reaping happens after in the loop below. A
            // reaped pid is never signalled (readiness dead-detection
            // removes it from `host_pids`).
            // SAFETY: killpg/kill on our own child and its group.
            unsafe {
                libc::killpg(*pid, libc::SIGKILL);
                libc::kill(*pid, libc::SIGKILL);
            }
            let _ = services::reap(*pid);
        }
        let _ = sys::kill(self.init_pid, libc::SIGKILL);
        let _ = services::reap(self.init_pid);
    }
}

fn run_session(start: SessionStart<'_>) -> Result<SessionEnd> {
    let SessionStart {
        args,
        policy,
        plan,
        initial,
        sdir,
        roots,
        uid,
        gid,
        username,
        allow_host_abstract,
        verbose,
        risk_entries,
        services,
        forwards,
        host_services,
        ssh,
        session_id,
        incarnation,
        declared_env,
        ready_fd,
        limits,
        gpu,
        gpu_devices,
        listener,
    } = start;
    let session_started = std::time::Instant::now();
    // Phase: prepare.
    prepare_session_files(sdir, &policy, risk_entries)?;
    let (audit, tty, root_dir) = prepare_session_dirs(sdir, args)?;
    // 0.5.0 (B3, C1): the workspace this session belongs to and the git
    // snapshot taken *before* the sandbox runs, so the stop-time diff sees
    // only what changed during this session. The workspace was recorded in
    // session.json at creation (local override); re-read it here so the
    // supervisor and the record agree.
    let workspace = sessionmeta::read(&sdir.path).and_then(|m| m.workspace);
    let workspace = match workspace {
        Some(w) => w,
        None => workspace::WorkspaceRef {
            id: workspace_id_for(policy.cwd.clone(), args.workspace.as_deref()),
            name: workspace_name_for(policy.cwd.clone(), args.workspace.as_deref()),
        },
    };
    let workspace_dir = workspace::workspace_dir(&workspace.id);
    // Item 6: warn once per process when the state home is the ephemeral
    // /tmp fallback. (For a detached supervisor this lands in
    // supervisor.log like the other startup warnings.)
    workspace::warn_if_tmp_state_home();
    let journal = crate::journal::Journal::new(workspace_dir.clone(), session_id.to_owned());
    let session_name = sessionmeta::read(&sdir.path).and_then(|m| m.name);
    journal.session_start_with_marker(session_name.as_deref());
    // 0.7.1 (ADR 0025): one `gpu/attached` record + `gpu.json`
    // (for `ls --json`), after the device checks passed and the
    // bind is in the plan. Node names only, never paths.
    if let Some(req) = &gpu {
        let nodes: Vec<String> = gpu_devices
            .iter()
            .filter_map(|d| d.strip_prefix("dri/").map(str::to_string))
            .collect();
        let file = crate::gpu::GpuFile {
            vendor: req.vendor.clone(),
            nodes: nodes.clone(),
        };
        if let Err(e) = crate::gpu::write_gpu_file(&sdir.path, &file) {
            return Err(anyhow!(
                "{}: writing gpu.json: {e}",
                crate::gpu::E_GPU_UNAVAILABLE
            ));
        }
        // Journal after gpu.json is durable (limits/applied has
        // the same placement: after the cgroup writes succeed).
        // The BindDevice ops are in the plan the helper executes.
        journal.gpu_attached(&req.vendor, &nodes);
    }
    // 0.7.0 (plan §3): cgroup setup, inside the scope. The
    // session dir exists by now, so a failure can be journaled
    // as `limits/unavailable` (post-prepare path) + exit 125.
    // dirfds are opened here, before any unshare (B6). On
    // success: `limits/applied` + `limits.json`.
    let mut session_cgroup_fd: Option<OwnedFd> = None;
    let mut limits_oom_baseline: Option<Option<u64>> = None;
    if limits.is_requested() {
        match crate::limits::setup_scope(&limits) {
            Ok(setup) => {
                let file = crate::limits::LimitsFile {
                    effective: limits,
                    scope_unit: format!("hisn-{session_id}.scope"),
                    cgroup_subpath: setup.session_subpath.clone(),
                };
                if let Err(e) = crate::limits::write_limits_file(&sdir.path, &file) {
                    journal.limits_unavailable("write-failed", "limits.json", &e.to_string());
                    return Err(anyhow!(
                        "{}: writing limits.json: {e}",
                        crate::limits::E_LIMITS_UNAVAILABLE
                    ));
                }
                // spawn_path: clone3 is the primary (plan §3).
                // The helper reports the path it actually used on
                // every ok reply; the supervisor records
                // "clone3" here and amends it if the first exec
                // falls back to self-move.
                journal.limits_applied(&limits, &file.scope_unit, "clone3");
                // Read the baseline BEFORE setup.session_fd moves.
                limits_oom_baseline = Some(read_oom_kill_from_session(&setup));
                session_cgroup_fd = Some(setup.session_fd);
            }
            Err(e) => {
                journal.limits_unavailable("delegate-failed", "setup_scope", &e.to_string());
                return Err(anyhow!("{}: {e}", crate::limits::E_LIMITS_UNAVAILABLE));
            }
        }
    }
    let git_before = gitreport::snapshot(&policy.cwd);
    let oom_baseline = match limits_oom_baseline {
        Some(v) => v,
        None => read_oom_kill(&own_memory_events_path()),
    };
    let mut rules = static_rules(&plan, &policy, &roots);
    let prepared = prepare_session_env(
        &mut PrepareEnvArgs {
            policy: &policy,
            plan: &plan,
            initial: &initial,
            username,
            declared_env,
            ssh,
            ssh_agent_socket: args.ssh_agent_socket.as_deref(),
            git_user_name: args.git_user_name.as_deref(),
            git_user_email: args.git_user_email.as_deref(),
            sdir,
        },
        &mut rules,
    )?;
    let exec_rules = prepared.exec_rules.clone();
    let exec_rules_for_services = exec_rules.clone();
    let exec_policy = policy.clone();
    let exec_ll = prepared.ll.clone();
    let exec_require_scope = landlock::scope_required(&policy, allow_host_abstract);
    let exec_seccomp = prepared.seccomp_progs.clone();

    let cfg = InitConfig {
        policy: policy.clone(),
        plan: plan.clone(),
        landlock: prepared.ll,
        require_scope: landlock::scope_required(&policy, allow_host_abstract),
        seccomp: prepared.seccomp_progs,
        root_dir,
        argv: args.command.clone(),
        env: prepared.session_env,
        use_pty: tty,
        detach: args.detach,
        uid,
        gid,
        new_cgroup: session_cgroup_fd.is_some(),
    };

    // ADR 0022 open mode: find the DNS upstreams before anything is
    // created. A session whose responder could only answer SERVFAIL does
    // not start; the error names the files that were checked.
    let dns_upstreams = if policy.network == Network::Open {
        crate::dns::discover_upstreams(policy.nameservers.as_deref()).map_err(|e| anyhow!(e))?
    } else {
        Vec::new()
    };

    // Phase: namespaces (userns S + init clone + GO/READY handshake).
    let Namespaces {
        pid,
        master,
        sup_end,
        sandbox_pidns,
        mntns_fd,
        exec_ns,
        net_listener,
        dns_fds,
    } = start_namespaces(uid, gid, cfg, verbose, sdir, session_cgroup_fd.as_ref())?;
    let mut guard = SessionGuard::new(pid);
    // 0.7.0: arm the abnormal-teardown cgroup.kill (plan §3).
    // Duplicate the supervisor's fd so both the guard and the
    // normal stop path hold one.
    if let Some(cg) = &session_cgroup_fd {
        // 0.7.0 Gate B2: checked try_clone, not unchecked dup.
        guard.cgroup_session = Some(cg.try_clone().context("duplicating session cgroup fd")?);
    }

    // ADR 0022 open mode: netns-differs startup assertion (fails closed).
    // The supervisor must NOT be in the sandbox netns; if it is (e.g. a
    // missing CLONE_NEWNET), outbound connects would silently hit the
    // sandbox namespace and interception is meaningless.
    //
    // The sandbox netns fd is `exec_ns.net` (opened before GO, while init
    // is still dumpable) — never a `/proc/<init>/ns/net` read after init
    // sets PR_SET_DUMPABLE=0, which the kernel refuses with EACCES and
    // made every open session fail closed (host-verified). Both sides
    // are fstat of open fds: the sandbox netns fd vs our own netns fd.
    if policy.network == Network::Open {
        check_netns_differs(&exec_ns.net)?;
        crate::notif::probe_features().map_err(|e| anyhow!(e))?;
    }

    // Phase: helpers (grant helper + exec helper, still single-threaded).
    // The namespace fds are dropped as soon as the helpers are forked (the
    // helpers hold their own dups): the supervisor must not pin the
    // namespaces — and hold 7–8 extra fds — for the session's lifetime.
    let (helper, mut exec_client) = start_helpers(
        &mntns_fd,
        exec_ns,
        exec_policy,
        exec_ll,
        exec_require_scope,
        exec_seccomp,
        // 0.7.0: the exec helper spawns every C into session/
        // via clone3 (plan §3). Duplicate the supervisor's fd so
        // the supervisor keeps its own for stop.
        session_cgroup_fd
            .as_ref()
            .map(|fd| fd.try_clone())
            .transpose()
            .context("duplicating session cgroup fd")?,
        args.ready_fd,
    )?;
    drop(mntns_fd);

    // ADR 0022: one journal handle for the network path (both connect
    // engines and the DNS responder), taken before the original moves
    // into start_control. Its records go through one bounded queue, so a
    // verdict never waits on a journal write. Only open mode has a
    // network path (and only then is the queue's writer thread started).
    let net_journal =
        (policy.network == Network::Open).then(|| Arc::new(journal.clone_for_engine()));
    let exec_net_listener = exec_client.net_listener.take();

    // Phase: control (shared state, listener, initial grants, forwards, SSH).
    let control = start_control(&mut SessionControlArgs {
        uid,
        pid,
        sandbox_pidns,
        policy: &policy,
        risk_entries,
        rules,
        helper: Some(helper),
        audit: Some(audit),
        journal: Some(journal),
        workspace_dir: workspace_dir.clone(),
        workspace: workspace.clone(),
        git_before: git_before.clone(),
        exec_client: Some(exec_client),
        exec_rules: Some(exec_rules),
        sdir,
        allow_host_abstract,
        initial: &initial,
        forwards,
        ssh_proxy_listener: prepared.ssh_proxy_listener,
        ssh,
        ssh_upstream: prepared.ssh_upstream,
        ssh_allowed_keys: prepared.ssh_allowed_keys,
        session_id,
        incarnation,
        listener: Some(listener),
    })?;
    let shared = control.shared;
    // Session start is journaled once, by the standalone journal above (the
    // durable record). Shared's `journal_session_start` is kept for the
    // start-time git-change snapshot; calling both recorded a duplicate
    // session/start, which the review flagged.
    shared.journal_session_start();
    // ADR 0022 open mode: start one connect engine per listener (init's
    // tree and the exec tree) and the DNS responder on the sockets init
    // bound. All three live until this function returns: the engines are
    // joined by their Drop, the responder by `dns_shutdown` below.
    let _net_engine = net_listener
        .map(|l| crate::notif::NotifEngine::start(l, net_journal.clone(), CONNECT_DEADLINE_S));
    // 0.6.1: the exec-tree engine stamps its records with the seat of
    // the exec that caused them (the map `do_exec` fills); the main
    // command's engine has no seats, so its records stay null.
    // The live map is `shared.exec_seats`; the lookup closure captures
    // a clone of the `Shared` Arc (one extra, bounded, per session).
    let exec_seats_lookup: crate::notif::SeatLookup = {
        let shared_ref = std::sync::Arc::clone(&shared);
        std::sync::Arc::new(move |pid: i32| {
            shared_ref
                .exec_seats
                .lock()
                .expect("exec_seats")
                .get(&pid)
                .cloned()
                .and_then(|e| e.map(|es| es.seat))
        })
    };
    let _exec_engine = exec_net_listener.map(|l| {
        crate::notif::NotifEngine::start_seated(
            l,
            net_journal.clone(),
            CONNECT_DEADLINE_S,
            Some(exec_seats_lookup.clone()),
        )
    });
    let dns_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dns_handle = dns_fds.map(|(udp, tcp)| {
        let sd = dns_shutdown.clone();
        let j = net_journal.clone();
        std::thread::spawn(move || crate::dns::run(udp, tcp, dns_upstreams, &sd, j))
    });
    let listener = control.listener;
    let handler = control.handler;
    let ssh_agent_expose = control.ssh_agent_expose;

    // Phase: services (host services, then in-sandbox services).
    let mut host_pids: Vec<(i32, profile::StopSpec)> = Vec::new();
    start_host_services(host_services, &shared, &mut guard, &mut host_pids)?;
    let service_handles = start_in_sandbox_services(services, &shared, &exec_rules_for_services)?;

    // START + control thread + ready reporting.
    sys::send_with_fd(sup_end.as_raw_fd(), &[MSG_START], None)?;
    thread::spawn(move || {
        // Process-directed signals (SIGCHLD, SIGTERM, ...) must be handled by
        // the main thread, which waits for them in `sigsuspend`. A thread that
        // leaves them unblocked can be picked by the kernel as the recipient:
        // the handler then runs here and the main thread is never woken.
        // Threads spawned by `serve` inherit this mask.
        let _ = sig::block(&[
            libc::SIGTERM,
            libc::SIGINT,
            libc::SIGHUP,
            libc::SIGWINCH,
            libc::SIGCHLD,
        ]);
        control::serve(listener, handler)
    });
    report_ready(args, ready_fd, sdir, session_id, ssh_agent_expose);

    // 0.7.0 Block 3 (plan §4): the OOM/pids watchers. Both poll
    // the session cgroup through the dirfd (`/proc/self/fd/N`,
    // no path races) every 100 ms and journal on increase.
    // Inotify on the two event files would be tighter but the
    // 100 ms poll avoids a new fd-watch subsystem and is ample
    // for journal telemetry — this is measurement, not protection
    // (the kernel enforces the limits either way).
    //
    // The memory watcher also stamps `last_oom_kill` (shared with
    // the stop-cause computation below, which needs "the last
    // observed value" per plan §4 — not "since start"). The pids
    // watcher rate-limits to one `limits/pids-max` per 5 s burst
    // window (same discipline as `ssh/sign-summary`).
    // Both threads exit when `watcher_stop` is set (session end);
    // they are joined before `run_session` returns.
    let watcher_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let last_oom_kill: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(oom_baseline));
    // (total, when) of the last watcher-observed oom_kill increase.
    // The stop-cause rule uses this to decide whether the most
    // recent kill explains the death (plan §4: rule on the re-read
    // against the last observed count, not "since start").
    let oom_last_increase: Arc<Mutex<Option<(u64, std::time::Instant)>>> =
        Arc::new(Mutex::new(None));
    let watchers: Vec<thread::JoinHandle<()>> = if let Some(cg) = &session_cgroup_fd {
        let has_main = !args.command.is_empty();
        let memory_watcher = limits.memory_bytes.is_some() || limits.swap_bytes.is_some();
        let pids_watcher = limits.pids.is_some();
        let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
        if memory_watcher {
            let shared_for_oom = std::sync::Arc::clone(&shared);
            let stop_oom = std::sync::Arc::clone(&watcher_stop);
            let last_oom_clone = std::sync::Arc::clone(&last_oom_kill);
            let increase_clone = std::sync::Arc::clone(&oom_last_increase);
            let journal_oom = shared.journal.plain_clone();
            let cg_oom = cg
                .try_clone()
                .context("duplicating session cgroup fd for oom watcher")?;
            let memory_max = limits.memory_bytes.unwrap_or(0);
            handles.push(thread::spawn(move || {
                let _ = sig::block(&[
                    libc::SIGTERM,
                    libc::SIGINT,
                    libc::SIGHUP,
                    libc::SIGWINCH,
                    libc::SIGCHLD,
                ]);
                let mut prev: Option<u64> = *last_oom_clone.lock().expect("last_oom");
                // The emit step, extracted so the loop and the final
                // read share it: every positive delta gets one record.
                let emit = |cur: Option<u64>, prev: &mut Option<u64>| {
                    let total = cur.unwrap_or(0);
                    let live = shared_for_oom.live_workload_trees(has_main);
                    let exec_id = crate::limits::attribute_oom(&live);
                    let attributed = exec_id.is_some();
                    journal_oom.limits_oom(total, memory_max, exec_id.as_deref(), attributed);
                    *increase_clone.lock().expect("oom increase") =
                        Some((total, std::time::Instant::now()));
                    *last_oom_clone.lock().expect("last_oom") = cur;
                    *prev = cur;
                };
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    if stop_oom.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let cur = crate::limits::read_oom_kill_fd(&cg_oom);
                    let d = crate::limits::counter_delta(prev, cur);
                    if cur.is_some() {
                        prev = cur;
                    }
                    if d.is_some_and(|d| d > 0) {
                        // §4 attribution via the single tested pure
                        // function (Gate B3: no divergent inline copy);
                        // `count` is the cumulative total read from
                        // the counter, not the per-tick delta.
                        emit(cur, &mut prev);
                    }
                }
                // Final read: a kill that landed between the last
                // tick and `watcher_stop` (a fast OOM ends the
                // session within one 100 ms tick) must still get its
                // `limits/oom` record (Gate: sub-100 ms OOM).
                let cur = crate::limits::read_oom_kill_fd(&cg_oom);
                if crate::limits::counter_delta(prev, cur).is_some_and(|d| d > 0) {
                    emit(cur, &mut prev);
                }
            }));
        }
        if pids_watcher {
            let stop_pids = std::sync::Arc::clone(&watcher_stop);
            let journal_pids = shared.journal.plain_clone();
            let cg_pids = cg
                .try_clone()
                .context("duplicating session cgroup fd for pids watcher")?;
            let pids_max_cfg = limits.pids.unwrap_or(0);
            handles.push(thread::spawn(move || {
                let _ = sig::block(&[
                    libc::SIGTERM,
                    libc::SIGINT,
                    libc::SIGHUP,
                    libc::SIGWINCH,
                    libc::SIGCHLD,
                ]);
                let mut prev = crate::limits::read_pids_max_fd(&cg_pids);
                let mut last_emit: Option<std::time::Instant> = None;
                let mut pending: Option<u64> = None;
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    if stop_pids.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let cur = crate::limits::read_pids_max_fd(&cg_pids);
                    let d = crate::limits::counter_delta(prev, cur);
                    if cur.is_some() {
                        prev = cur;
                    }
                    if d.is_some_and(|d| d > 0) {
                        pending = Some(cur.unwrap_or(0));
                        let may_emit = last_emit
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(5));
                        if may_emit {
                            journal_pids.limits_pids_max(pids_max_cfg, pending.take().unwrap_or(0));
                            last_emit = Some(std::time::Instant::now());
                        }
                    }
                }
                // Trailing flush: a burst tail inside the 5 s window
                // is never dropped (Gate B3).
                if let Some(v) = pending {
                    journal_pids.limits_pids_max(pids_max_cfg, v);
                }
            }));
        }
        handles
    } else {
        Vec::new()
    };

    // Phase: wait (idle timer + relay).
    let idle_timer = start_idle_timer(&policy, &shared, pid);
    let relay = relay_and_wait(pid, master, tty, &|| {
        let _ = shared.stop_detached();
    });
    let code = relay.code;
    // 0.6.4 (B9): init is gone. Set the stop flag at once (a waiter that sees
    // its status socket close waits for it, bounded) and end the detached
    // execs; the list goes into `session/stop` below.
    let detached_ended = shared.stop_detached();
    // ADR 0022: the sandbox is gone. Stop the DNS responder and write
    // out the network records still queued (bounded), so `hisn journal`
    // right after the session shows them. The engines stop when
    // `_net_engine` / `_exec_engine` drop at the end of this function.
    dns_shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(h) = dns_handle {
        let _ = h.join();
    }
    if let Some(j) = &net_journal {
        j.net_flush(std::time::Duration::from_secs(2));
    }
    // 0.6.7: flush the sign queue the same way (the accept loop's writer is
    // otherwise detached and queued ssh/sign records could be lost at stop).
    if let Some(j) = &control.sign_journal {
        j.net_flush(std::time::Duration::from_secs(2));
    }
    // The session is live and ending on the normal path: the guard must not
    // kill and reap init again (relay_and_wait already reaped it). The stop
    // paths below own the remaining cleanup.
    guard.disarm();
    let idle_expired_after = idle_timer.and_then(|t| t.join().ok().flatten());

    // 0.5.0 (B3, C2): session stop and the git-change report, journaled after
    // the sandbox has exited. Report only (Part C): nothing is reverted.
    // `journal_session_with("stop", ..)` syncs; the git-change append after it must
    // be synced too, or the stop record can be lost on a power failure
    // right after exit (R2).
    // 0.6.3 (Block 7): why the session ended. The state is read here, after
    // the idle timer was joined: `hisn stop` and idle expiry both record
    // `stopping` before anything is signalled.
    for s in &relay.signals {
        shared.journal_session_with(
            "signal",
            json!({ "signal": s, "signal_name": control::signal_name(*s), "sender": "unknown" }),
        );
    }
    let stop_requested =
        sessionmeta::read(&sdir.path).is_some_and(|m| state_is_stop_request(m.state));
    let cause = session_end_cause(
        idle_expired_after.is_some(),
        !relay.signals.is_empty(),
        stop_requested,
        relay.detail,
    );
    // 0.7.0 Block 3 (plan §4): init OOM. Init died by SIGKILL
    // (StatusDetail::Signal(9)) and `oom_kill` increased since
    // the *last observed* value (the watcher's stamp, which the
    // watcher updates on every tick it sees), and the stop was
    // not self-initiated (no `hisn stop`/`idle`/`supervisor-signal`
    // — those are the higher-priority causes checked above, and
    // the watcher + this re-read exclude them explicitly).
    // The synchronous re-read happens here, after init's exit is
    // known, so the delta vs the last tick is the kill's own
    // contribution (the watcher may not have ticked yet).
    let cause = if let Some(cg) = &session_cgroup_fd {
        // Stop the watchers FIRST (Gate B3 race + ordering):
        // both signals below are final only after the join, and
        // watcher records precede `session/stop` in the journal.
        watcher_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        for h in watchers {
            let _ = h.join();
        }
        // Plan 4: "on init's SIGKILL exit, the supervisor
        // synchronously re-reads session/memory.events and
        // compares oom_kill against the last observed count".
        // The re-read (vs the watcher's stamp) catches kills the
        // 100 ms watcher never ticked on — a fast foreground OOM
        // ends the session within one tick (Gate B3 rerun).
        let re_read_increased = crate::limits::counter_delta(
            *last_oom_kill.lock().expect("last_oom"),
            crate::limits::read_oom_kill_fd(cg),
        )
        .is_some_and(|d| d > 0);
        // Gate F: the re-read delta alone misses the case where
        // the watcher ticked between init's death and its reap
        // (delta zero, but the kill is inside the journaled
        // record). So also count an increase the watcher journaled
        // recently — within 1 s of the stop decision, because
        // stops that explain a SIGKILL/137 follow a reap within
        // milliseconds. An increase hours ago (unrelated exec OOM)
        // must not flip the cause: the old sticky flag did.
        let last_increase_age = oom_last_increase
            .lock()
            .expect("oom increase")
            .map(|(_, at)| at.elapsed());
        let oom_seen = oom_increase_explains_stop(re_read_increased, last_increase_age);
        oom_cause(
            relay.detail,
            oom_seen,
            stop_requested,
            idle_expired_after.is_some(),
            !relay.signals.is_empty(),
        )
    } else {
        cause
    };
    let mut stop_data = json!({
        "cause": cause,
        "duration_ms": session_started.elapsed().as_millis(),
    });
    match relay.detail {
        Some(init::StatusDetail::Code(c)) => {
            stop_data["exit_code"] = json!(c);
            if cause == "command-signal" {
                stop_data["signal"] = json!(c - 128);
                stop_data["signal_name"] = json!(control::signal_name(c - 128));
            }
        }
        Some(init::StatusDetail::Signal(n)) => {
            stop_data["signal"] = json!(n);
            stop_data["signal_name"] = json!(control::signal_name(n));
        }
        None => {}
    }
    // Gate B2 (second round): for limits sessions the AFTER read
    // must come from session/ too (like the baseline) — the old
    // code read the supervisor's own cgroup and compared two
    // different counters. Fd-ownership review: read through
    // `session_cgroup_fd` (the same dirfd as the baseline),
    // never through a reconstructed path — `own_cgroup_subpath()`
    // names the scope, and `session/` hangs off the supervisor's
    // own cgroup sibling, so a path join can silently miss.
    let oom_after = if let Some(cg) = &session_cgroup_fd {
        read_oom_kill(
            &std::path::PathBuf::from("/proc/self/fd")
                .join(format!("{}/memory.events", cg.as_raw_fd())),
        )
    } else {
        read_oom_kill(&own_memory_events_path())
    };
    if let Some(d) = oom_kill_delta(oom_baseline, oom_after) {
        stop_data["oom_kill_delta"] = json!(d);
    }
    if !detached_ended.is_empty() {
        stop_data["detached_execs_ended"] = Value::Array(detached_ended);
    }
    shared.journal_session_with("stop", stop_data);
    shared.journal_git_change(&policy.cwd);
    shared.sync_journal();

    // Phase: teardown (host services, in-sandbox services, drain).
    // The watchers were already stopped and joined above (before
    // the cause computation); their journal records precede
    // `session/stop` and no watcher outlives the session cgroup.
    teardown_services(&host_pids, &service_handles);
    control::drain(std::time::Duration::from_secs(2));
    // 0.7.0 (plan §3): stop — write 1 to session/cgroup.kill,
    // poll cgroup.events until populated 0 (bounded 10 s),
    // reaping init during the poll so a zombie init cannot hold
    // populated 1. Only session/ is removed by hisn (rmdir when
    // empty); supervisor/ is removed by systemd with the scope.
    if let Some(cg) = &session_cgroup_fd {
        crate::limits::stop_cgroup(cg, pid);
    }
    drop(shared);
    Ok(SessionEnd {
        code,
        idle_expired_after,
    })
}

/// The `cause: "oom"` override (plan 4), pure and table-tested
/// (Gate B3: it was inline in `run_session`, untestable).
/// Returns `"oom"` iff init died by SIGKILL (`Signal(9)`, or
/// `Code(137)` — init folds a command's SIGKILL into 128+n,
/// `init::decode_status`), the OOM watcher saw an `oom_kill`
/// increase, and the stop was not self-initiated.
fn oom_cause(
    detail: Option<init::StatusDetail>,
    oom_seen: bool,
    stop_requested: bool,
    idle_expired: bool,
    supervisor_signal: bool,
) -> &'static str {
    let init_oom_killed = matches!(
        detail,
        Some(init::StatusDetail::Signal(9)) | Some(init::StatusDetail::Code(137))
    );
    let self_initiated = stop_requested || idle_expired || supervisor_signal;
    if init_oom_killed && oom_seen && !self_initiated {
        "oom"
    } else {
        crate::supervisor::session_end_cause(
            idle_expired,
            supervisor_signal,
            stop_requested,
            detail,
        )
    }
}

/// Whether an oom_kill increase explains a stop at exit time
/// (Gate F re-check: the rule was inline in `run_session`,
/// untested). `re_read_increased`: the synchronous re-read at
/// record time rose vs the last observed count. `last_increase_age`:
/// the watcher's last journaled increase, which covers the case
/// where the watcher ticked between init's death and its reap
/// (delta zero but the kill is inside the journaled record).
/// A kill journaled long before the stop must not flip the
/// cause: the old sticky flag did (exec OOM at minute 1, then
/// `kill -9` at hour 3 → wrongly `cause: "oom"`).
fn oom_increase_explains_stop(
    re_read_increased: bool,
    last_increase_age: Option<std::time::Duration>,
) -> bool {
    re_read_increased
        || last_increase_age.is_some_and(|age| age <= std::time::Duration::from_secs(1))
}

/// Phase `prepare` (file part): write the resolved policy, `risk.json`,
/// the audit log handle and `supervisor.pid`. Before any namespace setup.
fn prepare_session_files(
    sdir: &SessionDir,
    policy: &ResolvedPolicy,
    risk_entries: &[profile::RiskEntry],
) -> Result<()> {
    sdir.write_resolved_policy(&policy.to_toml())?;
    // Write risk.json (the risk labels for this session, DESIGN §16).
    let risk_json = serde_json::to_string_pretty(&serde_json::json!({
        "labels": risk_entries.iter().map(|e| serde_json::json!({
            "capability": e.capability,
            "label": e.label.kebab(),
        })).collect::<Vec<_>>(),
    }))?;
    fs::write(sdir.path.join("risk.json"), risk_json).context("writing risk.json")?;
    // Write supervisor.pid for stale-detection. Written after the dir is
    // created and before unshare — a crash here leaves a dir without the
    // pid file, which is_stale treats as "not stale" (fail safe).
    sdir.write_supervisor_pid(std::process::id() as i32)
        .context("writing supervisor.pid")?;
    Ok(())
}

/// Phase `prepare` (dirs part): open the audit log, report whether stdio is
/// a terminal, create the sandbox root dir.
fn prepare_session_dirs(sdir: &SessionDir, args: &RunArgs) -> Result<(Audit, bool, PathBuf)> {
    let audit = Audit::open(&sdir.audit_path())?;
    // A detached session has no command, hence no terminal to relay.
    let tty = !args.detach && sys::isatty(0);
    let root_dir = sdir.path.join("root");
    fs::create_dir(&root_dir).context("creating root dir")?;
    Ok((audit, tty, root_dir))
}

/// Phase `prepare` (env part): landlock/seccomp plans, step-7 scrub,
/// SSH proxy listener binding, session-env composition and exec rules.
struct PreparedEnv {
    ll: crate::landlock::LandlockPlan,
    seccomp_progs: Vec<seccompiler::BpfProgram>,
    session_env: std::collections::BTreeMap<String, String>,
    exec_rules: ExecRules,
    ssh_proxy_listener: Option<UnixListener>,
    /// 0.6.7: the resolved upstream agent socket, read once here (host
    /// side). `start_control` reads this, never re-reads `SSH_AUTH_SOCK`,
    /// so a caller socket can never silently fall back to the default.
    ssh_upstream: Option<String>,
    /// Effective normalized allowlist for the SSH agent proxy.
    ssh_allowed_keys: Option<Vec<String>>,
}

struct PrepareEnvArgs<'a> {
    policy: &'a ResolvedPolicy,
    plan: &'a [mounts::MountOp],
    initial: &'a [(String, Mode)],
    username: &'a str,
    declared_env: &'a std::collections::BTreeMap<String, String>,
    ssh: Option<&'a profile::SshConfig>,
    /// 0.6.7: `--ssh-agent-socket` (CLI wins over the profile key).
    ssh_agent_socket: Option<&'a str>,
    git_user_name: Option<&'a str>,
    git_user_email: Option<&'a str>,
    sdir: &'a SessionDir,
}

fn prepare_session_env(a: &mut PrepareEnvArgs<'_>, rules: &mut Rules) -> Result<PreparedEnv> {
    let policy = a.policy;
    let plan = a.plan;
    let initial = a.initial;
    let username = a.username;
    let declared_env = a.declared_env;
    let ssh = a.ssh;
    let sdir = a.sdir;
    // Landlock write set includes initial rw grants.
    let initial_rw: Vec<PathBuf> = initial
        .iter()
        .filter(|(_, m)| *m == Mode::Rw)
        .map(|(p, _)| PathBuf::from(p))
        .collect();
    // An initial rw grant is part of the Landlock write set by construction, so
    // the grant rules must accept it (round-2 finding).
    rules.grantable_rw.extend(initial_rw.iter().cloned());
    let ll = landlock::plan(policy, &initial_rw);
    let seccomp_progs = seccomp::build(&policy.extra_deny)?;

    // 0.4.1 step 7: read the host env with `vars_os` — `env::vars()` panics on a
    // non-UTF-8 name/value, and the host env is untrusted. Non-UTF-8 entries
    // are converted lossily; the scrub allowlist then decides what reaches the
    // child, so a lossy value cannot leak an unvetted name.
    let host_env: Vec<(String, String)> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let visible = |p: &Path| {
        mounts::expected_targets(plan)
            .iter()
            .any(|t| p.starts_with(t))
            || p.starts_with(&policy.cwd)
    };
    let scrub = senv::scrub(
        policy,
        host_env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        username,
        visible,
    );

    // 0.3.2: SSH agent T1 proxy. Bind the proxy socket on the host side
    // (before unshare — must not spawn threads), then spawn the accept loop
    // after the init clone (the process is multithreaded by then). The
    // proxy socket is forwarded into the sandbox at /run/ssh-agent.sock
    // and SSH_AUTH_SOCK is set in the scrubbed env.
    let mut ssh_proxy_listener: Option<UnixListener> = None;
    let ssh_agent_expose = "/run/ssh-agent.sock";
    let mut ssh_sock_expose: Option<&str> = None;
    let mut ssh_upstream: Option<String> = None;
    let mut ssh_allowed_keys: Option<Vec<String>> = None;
    let mut git_selected: Option<crate::ssh_agent::AgentIdentity> = None;
    if a.ssh_agent_socket.is_some() && !(ssh.is_some_and(|c| c.agent)) {
        anyhow::bail!(
            "--ssh-agent-socket requires --ssh-agent, --ssh-key, --git-sign, or [ssh] agent = true"
        );
    }
    if let Some(ssh_cfg) = ssh
        && ssh_cfg.agent
    {
        // 0.6.7: CLI wins over the profile key, which wins over SSH_AUTH_SOCK.
        let host_auth_sock = match a.ssh_agent_socket.or(ssh_cfg.socket.as_deref()) {
            Some(p) => p.to_owned(),
            None => std::env::var("SSH_AUTH_SOCK").context(
                "ssh-agent: SSH_AUTH_SOCK is not set (agent = true requires a host agent)",
            )?,
        };
        crate::ssh_agent::check_host_agent(&host_auth_sock)?;
        if ssh_cfg.git_sign {
            let (selected, narrowed) =
                crate::ssh_keys::select_git_signing_key(&host_auth_sock, &ssh_cfg.keys)?;
            git_selected = Some(selected);
            ssh_allowed_keys = Some(narrowed);
        } else {
            ssh_allowed_keys = Some(ssh_cfg.keys.clone());
        }
        ssh_upstream = Some(host_auth_sock);
        let proxy_socket_path = sdir.path.join("ssh-agent.sock");
        ssh_proxy_listener = Some(
            crate::ssh_agent::bind_proxy_socket(&proxy_socket_path).context("ssh-agent proxy")?,
        );
        // The proxy socket is forwarded into the sandbox at
        // ssh_agent_expose after init is ready; SSH_AUTH_SOCK is injected
        // into the session env by compose_session_env below.
        ssh_sock_expose = Some(ssh_agent_expose);
    }

    for n in &scrub.secretish_passed {
        eprintln!("hisn: warning: env.pass forwards {n}, which looks like a secret");
    }

    // 0.4.0 step 4: ONE composition for the main command and every
    // exec/attach (env::compose_session_env, unit-tested): scrub base
    // (env_pass, env_set, computed) < SSH_AUTH_SOCK < declared --env keys.
    // Computed names cannot appear in declared_env — run() refuses them.
    let mut session_env = crate::env::compose_session_env(scrub, ssh_sock_expose, declared_env);
    let git_defaults = crate::ssh_keys::build_git_sign_env_defaults(
        git_selected.as_ref(),
        a.git_user_name,
        a.git_user_email,
        &session_env,
    );
    crate::env::apply_git_config_defaults(&mut session_env, &git_defaults)?;
    let exec_rules = ExecRules {
        env_pass: policy.env_pass.clone(),
        base_env: session_env.clone(),
        default_cwd: policy.cwd.display().to_string(),
        declared_env: declared_env.keys().cloned().collect(),
    };
    Ok(PreparedEnv {
        ll,
        seccomp_progs,
        session_env,
        exec_rules,
        ssh_proxy_listener,
        ssh_upstream,
        ssh_allowed_keys,
    })
}

/// Outbound connect deadline of open mode, in seconds from `NOTIF_RECV`
/// (ADR 0022 decision 6).
const CONNECT_DEADLINE_S: u64 = 30;

/// Decide from the content of `kernel/yama/ptrace_scope` whether open
/// mode may start: only a number below 2 is accepted. 2 and 3 stop the
/// supervisor from reading a connect address, and content that is not a
/// number cannot be judged, so both refuse (fail closed).
pub fn yama_allows(content: &str) -> bool {
    content.trim().parse::<u32>().is_ok_and(|v| v < 2)
}

fn check_yama_ptrace_scope() -> Result<()> {
    const PATH: &str = "/proc/sys/kernel/yama/ptrace_scope";
    match fs::read_to_string(PATH) {
        // No Yama in this kernel: nothing restricts the read.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => bail!(
            "refusing to start network = \"open\": cannot read {PATH} ({e}), \
             so it is unknown whether connect addresses can be read"
        ),
        Ok(c) if yama_allows(&c) => Ok(()),
        Ok(c) => bail!(
            "refusing to start network = \"open\": {PATH} is {:?}; open mode reads \
             connect addresses with process_vm_readv, which needs 0 or 1",
            c.trim()
        ),
    }
}

/// 0.6.2: open mode needs Landlock TCP bind/connect rules (ABI >= 4,
/// Linux 6.7). Fail closed here, rather than discovering it inside init's
/// Landlock apply: the error names the requirement, and no session that
/// cannot be enforced is started.
fn check_landlock_net_abi() -> Result<()> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;
    // SAFETY: attr=NULL, size=0 with the VERSION flag is the documented probe.
    let v = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if (4..).contains(&v) {
        Ok(())
    } else if v >= 1 {
        bail!(
            "refusing to start network = \"open\": Landlock ABI v{v} < v4; \
             open mode needs TCP network rules (Linux 6.7+, ABI v4)"
        )
    } else {
        let e = io::Error::last_os_error();
        bail!(
            "refusing to start network = \"open\": Landlock unavailable ({e}); \
             open mode needs TCP network rules (Linux 6.7+, ABI v4)"
        )
    }
}

/// Phase `namespaces`: userns S, init clone, namespace fds, GO/READY.
struct Namespaces {
    pid: i32,
    master: Option<OwnedFd>,
    sup_end: OwnedFd,
    sandbox_pidns: u64,
    mntns_fd: OwnedFd,
    exec_ns: NsFds,
    /// ADR 0022 open mode: the connect-filter listener fd from init
    /// (None for none/host).
    net_listener: Option<OwnedFd>,
    /// ADR 0022 open mode: DNS responder fds from init (UDP, TCP).
    dns_fds: Option<(OwnedFd, OwnedFd)>,
}

fn start_namespaces(
    uid: u32,
    gid: u32,
    cfg: InitConfig,
    verbose: u8,
    sdir: &SessionDir,
    cgroup_session: Option<&OwnedFd>,
) -> Result<Namespaces> {
    // ---- 2. our own userns S + mount-ns copy (single-threaded here)
    write_s_maps_and_unshare(uid, gid)?;

    // ---- 3. clone init
    let (sup_end, init_end) = sys::socketpair()?;
    let mut flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS;
    if cfg.policy.network != Network::Host {
        flags |= libc::CLONE_NEWNET;
    }
    // Abort early for open mode (Yama >= 2 breaks process_vm_readv -> fail closed).
    if cfg.policy.network == Network::Open {
        check_yama_ptrace_scope()?;
        check_landlock_net_abi()?;
    }
    // SAFETY: single-threaded; the child immediately enters `init_main`,
    // which never returns into the supervisor's state.
    let pid = unsafe { sys::clone_ns(flags) }
        .context("clone sandbox init (are unprivileged user namespaces enabled?)")?;
    if pid == 0 {
        drop(sup_end);
        init::init_main(cfg, init_end);
    }
    drop(init_end);
    if verbose > 0 {
        eprintln!("hisn: session {} init pid {pid}", sdir.id);
    }

    // ---- 4. namespace fds, GO, READY
    let mntns_fd = open_ns(pid, "mnt")?;
    // The exec helper's namespaces, opened before `GO` while init is still
    // dumpable (D24). The root fd is not among them: see below.
    let ns_user = open_ns(pid, "user")?;
    let ns_mnt = open_ns(pid, "mnt")?;
    let ns_ipc = open_ns(pid, "ipc")?;
    let ns_uts = open_ns(pid, "uts")?;
    let ns_pid = open_ns(pid, "pid")?;
    let ns_net = if cfg.policy.network != Network::Host {
        Some(open_ns(pid, "net")?)
    } else {
        None
    };
    // 0.7.0 (plan §7 R4): init's cgroup namespace, opened before
    // GO while init is dumpable (D24), only when limits are active.
    // NOTE (Gate S2): this fd pins the namespace init is in at
    // open() time — init has NOT yet unshared CLONE_NEWCGROUP
    // (that happens after GO, init.rs:110), so the fd refers to
    // the host cgroup namespace, not init's new one, and is never
    // setns'd into (that attempt fails EPERM, see child_c). It is
    // carried in NsFds::cgroup for the helper's fd bookkeeping;
    // child_c gates on cgroup_session, not on this fd.
    let ns_cgroup = if cgroup_session.is_some() {
        Some(open_ns(pid, "cgroup")?)
    } else {
        None
    };
    let sandbox_pidns = sys::ns_inode(pid, "pid").context("sandbox pid namespace")?;
    // 0.7.0 (plan §3): host-side init move. Init is blocked in
    // recv_with_fd waiting for MSG_GO, so it cannot execute past
    // the move — the GO protocol itself is the happens-before.
    // If init already exited, the write fails and start fails
    // with E_LIMITS_UNAVAILABLE.
    //
    // 0.7.0 Gate B2: a failure AFTER the move must write
    // session/cgroup.kill (plan §3) — SessionGuard is not armed
    // until start_namespaces returns, so this is the only place.
    let moved = if let Some(cg) = cgroup_session {
        // 0.7.0 Gate B2: `try_clone` (checked) instead of raw
        // `libc::dup` — on failure `OwnedFd::from_raw_fd(-1)` is UB.
        let dup = cg.try_clone().context("duplicating session cgroup fd")?;
        if let Err(e) = crate::limits::move_pid_to_session(dup.as_raw_fd(), pid) {
            return Err(anyhow!(
                "{}: moving init into the session cgroup failed: {e}",
                crate::limits::E_LIMITS_UNAVAILABLE
            ));
        }
        true
    } else {
        false
    };
    // Errors after this point get the cgroup.kill treatment.
    macro_rules! bail_cleanup {
        ($($t:tt)*) => {{
            if moved
                && let Some(cg) = cgroup_session
            {
                let _ = crate::limits::kill_session(cg);
            }
            bail!($($t)*)
        }};
    }
    sys::send_with_fd(sup_end.as_raw_fd(), &[MSG_GO], None).map_err(|e| {
        if moved && let Some(cg) = cgroup_session {
            let _ = crate::limits::kill_session(cg);
        }
        anyhow::Error::from(e).context("sending GO to sandbox init")
    })?;
    let mut buf = [0u8; 4096];
    // READY may carry up to MAX_READY_FDS fds in open mode (root + pty? +
    // listener + dns x2); the control cap (4) would truncate it.
    let ready =
        sys::recv_with_fds_cap(sup_end.as_raw_fd(), &mut buf, sys::MAX_READY_FDS).map_err(|e| {
            if moved && let Some(cg) = cgroup_session {
                let _ = crate::limits::kill_session(cg);
            }
            anyhow::Error::from(e).context("waiting for sandbox setup")
        })?;
    if ready.truncated {
        bail_cleanup!("sandbox init sent an oversized setup message");
    }
    let n = ready.len;
    // READY fd order (ADR 0022): root, pty_master?, listener?, dns_udp?, dns_tcp?
    // The pty slot is present iff cfg.use_pty; the open slots iff open mode.
    // The count is validated exactly per configuration; a missing or extra
    // fd is a startup failure (the startup-ownership contract from the
    // pre-implementation review).
    let is_open = cfg.policy.network == Network::Open;
    let has_pty = cfg.use_pty;
    let mut ready_fds = ready.fds.into_iter();
    let ready_root = ready_fds.next();
    let master = if has_pty { ready_fds.next() } else { None };
    if has_pty && master.is_none() {
        bail_cleanup!("sandbox init did not send its pty master with READY");
    }
    let (net_listener, dns_udp, dns_tcp) = if is_open {
        let l = ready_fds.next();
        let u = ready_fds.next();
        let t = ready_fds.next();
        if ready_fds.next().is_some() {
            bail_cleanup!("sandbox init sent READY with extra fds");
        }
        (l, u, t)
    } else {
        if ready_fds.next().is_some() {
            bail_cleanup!("sandbox init sent READY with extra fds");
        }
        (None, None, None)
    };
    if is_open && (net_listener.is_none() || dns_udp.is_none() || dns_tcp.is_none()) {
        bail_cleanup!("sandbox init did not send open-mode fds (listener + DNS x2)");
    }
    if n == 0 {
        let code = services::reap(pid);
        bail_cleanup!(
            "sandbox init exited during setup (status {code}); run with -v and check `hisn check`"
        );
    }
    match buf[0] {
        MSG_READY => {}
        MSG_ERROR => {
            let _ = services::reap(pid);
            bail_cleanup!(
                "sandbox setup failed: {}",
                String::from_utf8_lossy(&buf[1..n])
            );
        }
        other => bail_cleanup!("unexpected message {other:#x} from sandbox init"),
    }

    // The sandbox root comes from init itself, passed with READY (D25): by
    // now init is non-dumpable (D6), so `/proc/<init>/root` is out of reach,
    // and before `GO` it would still be the host root.
    let root =
        match ready_root.ok_or_else(|| anyhow!("sandbox init sent READY without its root fd")) {
            Ok(root) => root,
            Err(e) => {
                if moved && let Some(cg) = cgroup_session {
                    let _ = crate::limits::kill_session(cg);
                }
                return Err(e);
            }
        };
    let root_clone = match root.try_clone() {
        Ok(f) => f,
        Err(e) => {
            if moved && let Some(cg) = cgroup_session {
                let _ = crate::limits::kill_session(cg);
            }
            return Err(anyhow::Error::from(e).context("duplicating sandbox root fd"));
        }
    };
    let is_dir = fs::File::from(root_clone)
        .metadata()
        .is_ok_and(|m| m.is_dir());
    if !is_dir {
        if moved && let Some(cg) = cgroup_session {
            let _ = crate::limits::kill_session(cg);
        }
        bail!("sandbox root descriptor is not a directory");
    }
    let exec_ns = NsFds {
        user: ns_user,
        mnt: ns_mnt,
        ipc: ns_ipc,
        uts: ns_uts,
        pid: ns_pid,
        net: ns_net,
        root,
        cgroup: ns_cgroup,
    };
    Ok(Namespaces {
        pid,
        master,
        sup_end,
        sandbox_pidns,
        mntns_fd,
        exec_ns,
        net_listener,
        dns_fds: match (dns_udp, dns_tcp) {
            (Some(u), Some(t)) => Some((u, t)),
            _ => None,
        },
    })
}

/// Phase `helpers`: the persistent grant helper and the exec helper,
/// forked while still single-threaded. Both namespace fds are consumed
/// here (moved into the exec helper; the grant helper keeps its own dup
/// of the mount namespace), so the caller can drop its originals.
#[allow(clippy::too_many_arguments)]
fn start_helpers(
    mntns_fd: &OwnedFd,
    exec_ns: NsFds,
    exec_policy: ResolvedPolicy,
    exec_ll: crate::landlock::LandlockPlan,
    exec_require_scope: bool,
    exec_seccomp: Vec<seccompiler::BpfProgram>,
    cgroup_session: Option<OwnedFd>,
    ready_fd: Option<i32>,
) -> Result<(HelperClient, ExecClient)> {
    let helper = spawn_helper(mntns_fd, ready_fd)?;
    let exec_client = spawn_exec_helper(
        ExecContext {
            policy: exec_policy,
            landlock: exec_ll,
            require_scope: exec_require_scope,
            seccomp: exec_seccomp,
            ns: exec_ns,
            cgroup_session,
        },
        ready_fd,
    )?;
    Ok((helper, exec_client))
}

/// Phase `control`: the shared state, the control listener, the initial
/// grants, the forwards and the SSH forward. The listener is bound here;
/// it only accepts once the control thread starts (in `run_session`).
struct SessionControlArgs<'a> {
    uid: u32,
    pid: i32,
    sandbox_pidns: u64,
    policy: &'a ResolvedPolicy,
    risk_entries: &'a [profile::RiskEntry],
    rules: Rules,
    helper: Option<HelperClient>,
    audit: Option<Audit>,
    journal: Option<crate::journal::Journal>,
    workspace_dir: std::path::PathBuf,
    workspace: WorkspaceRef,
    git_before: gitreport::Snapshot,
    exec_client: Option<ExecClient>,
    exec_rules: Option<ExecRules>,
    sdir: &'a SessionDir,
    allow_host_abstract: bool,
    initial: &'a [(String, Mode)],
    forwards: &'a [profile::Forward],
    ssh_proxy_listener: Option<UnixListener>,
    ssh: Option<&'a profile::SshConfig>,
    /// 0.6.7: resolved upstream from prepare (never re-read from the env).
    ssh_upstream: Option<String>,
    /// Effective normalized allowlist for the SSH agent proxy.
    ssh_allowed_keys: Option<Vec<String>>,
    session_id: &'a str,
    incarnation: String,
    /// The listener, bound at publish time. `None` only for the
    /// (currently nonexistent) case of start_control being called
    /// without run_supervisor_inner — the bind fallback is kept
    /// only so any future caller does not reintroduce a race
    /// silently; there is no other caller today.
    listener: Option<UnixListener>,
}

struct SessionControl {
    shared: Arc<Shared>,
    listener: UnixListener,
    handler: Arc<dyn Handler>,
    ssh_agent_expose: &'static str,
    /// 0.6.7: the sign journal handle (shares the session's one queue);
    /// flushed at stop alongside `net_journal`.
    sign_journal: Option<crate::journal::Journal>,
}

fn start_control(a: &mut SessionControlArgs<'_>) -> Result<SessionControl> {
    let ssh_agent_expose = "/run/ssh-agent.sock";
    let mut ssh_proxy_listener = a.ssh_proxy_listener.take();
    // Single caller (run_session always passes the published-time
    // listener); the None fallback keeps any future caller honest.
    let listener = match a.listener.take() {
        Some(l) => l,
        None => bind_socket(&a.sdir.socket_path())?,
    };
    let shared = Arc::new(Shared {
        uid: a.uid,
        init_pid: a.pid,
        sandbox_pidns: a.sandbox_pidns,
        resolved_toml: a.policy.to_toml(),
        risk: a.risk_entries.to_vec(),
        rules: std::mem::take(&mut a.rules),
        table: Mutex::new(GrantTable::default()),
        held: Mutex::new(Default::default()),
        helper: Mutex::new(a.helper.take().expect("helper moved into control")),
        audit: a.audit.take().expect("audit moved into control"),
        journal: a.journal.take().expect("journal moved into control"),
        workspace_dir: a.workspace_dir.clone(),
        workspace: a.workspace.clone(),
        git_before: a.git_before.clone(),
        op_lock: Mutex::new(()),
        exec: a
            .exec_client
            .take()
            .expect("exec client moved into control"),
        exec_rules: a.exec_rules.take().expect("exec rules moved into control"),
        spawn_gate: SpawnGate::new(),
        exec_table: Mutex::new(ExecTable::default()),
        incarnation: a.incarnation.clone(),
        started_epoch_s: epoch_now_s(),
        detached: execlog::Registry::default(),
        detach_slots: execlog::Slots::new(execlog::MAX_DETACHED),
        stop_ended: Mutex::new(Vec::new()),
        spawn_path_seen: std::sync::atomic::AtomicBool::new(false),
        recent_exits: Mutex::new(Vec::new()),
        next_exec_id: std::sync::atomic::AtomicU64::new(1),
        seq: std::sync::atomic::AtomicU64::new(1),
        conns: Mutex::new(ConnRegistry::default()),
        services: Mutex::new(Default::default()),
        session_dir: a.sdir.path.clone(),
        session_json_lock: Mutex::new(()),
        idle_timeout_s: a.policy.idle_timeout_s,
        members_lock: Mutex::new(Default::default()),
        lease_lock: Mutex::new(()),
        lease_last_touch: Mutex::new(None),
        // The session start is activity (as in session.json's lease): a seat
        // nobody ever connects to expires too.
        last_activity_secs: std::sync::atomic::AtomicI64::new(crate::lifecycle::Clock::now_secs(
            &crate::lifecycle::SystemClock,
        )),
        seat_cache: Mutex::new(crate::seats::SeatCache::new()),
        exec_seats: Mutex::new(std::collections::BTreeMap::new()),
    });
    // The only way to start `network = "host"` without abstract-socket
    // scoping is the explicit flag; it is audited (DESIGN §7, B1).
    if a.allow_host_abstract && a.policy.network == Network::Host {
        shared.log(
            "session",
            "start",
            None,
            None,
            Some("allow-host-abstract-sockets"),
            None,
        );
    }
    // 0.6.4: retention of finished detached execs' files at start (plan 2.5);
    // best effort, off the start path's error handling.
    shared.prune_exec_logs();
    let handler: Arc<dyn Handler> = Arc::new(Ctl {
        sh: Arc::clone(&shared),
    });
    // The initial grants go through the same code as dynamic ones, called
    // directly: the socket is bound (clients queue in its backlog) but only
    // accepts once the session is fully set up (DESIGN §14.7).
    for (path, mode) in a.initial {
        let internal = authz::ClientRecord::internal(shared.uid, shared.next_seq());
        let auth = authz::authorize(
            &internal,
            &authz::SessionAuth {
                owner_uid: shared.uid,
                seats: Vec::new(),
            },
            &authz::Credential::Absent,
            &Request::Grant {
                path: path.to_string(),
                mode: *mode,
                recursive: false,
                client: None,
            },
        )
        .expect("internal startup grant is authorized as the owner");
        let r = shared.do_grant(&auth, &internal, path, *mode, false);
        if r["ok"] != true {
            bail!(
                "initial grant {path}: {}",
                r["message"].as_str().unwrap_or("failed")
            );
        }
    }
    // Process [[forward]] entries (DESIGN §17): expose host sockets inside.
    for f in a.forwards {
        if let Err(e) = shared.do_forward(&f.socket, &f.expose, &f.name) {
            bail!("forward {}: {e}", f.name);
        }
    }
    // 0.3.2: Spawn the SSH agent proxy accept loop and forward its socket
    // into the sandbox. The listener was bound before unshare (single-
    // threaded); the accept loop is spawned now (post-clone, multithreaded).
    let mut sign_journal_for_control: Option<crate::journal::Journal> = None;
    if let Some(listener) = ssh_proxy_listener.take() {
        // Resolved once in prepare; never re-read SSH_AUTH_SOCK here (an
        // env change after prepare must not change the upstream).
        let host_auth_sock = a.ssh_upstream.clone().unwrap_or_default();
        let ssh_keys = a
            .ssh_allowed_keys
            .clone()
            .or_else(|| {
                a.ssh
                    .and_then(|c| if c.agent { Some(c.keys.clone()) } else { None })
            })
            .unwrap_or_default();
        // 0.6.7: sign records go through one bounded queue (clone_for_engine
        // shares an existing queue, so the control return handle and the
        // accept loop share one writer); attribution walks the peer pid's
        // ancestry. Flushed at stop from run_session.
        let sj = shared.journal.clone_for_engine();
        sign_journal_for_control = Some(sj.clone_for_engine());
        let sign_journal = Some(sj);
        let attr_shared = Arc::clone(&shared);
        let attribute: crate::ssh_agent::AttributionFn =
            Arc::new(move |peer_pid, pidfd| attr_shared.attribute_sign_client(peer_pid, pidfd));
        let _ssh_handle = crate::ssh_agent::spawn_accept_loop(
            listener,
            host_auth_sock,
            ssh_keys,
            a.session_id.to_owned(),
            sign_journal,
            Some(attribute),
        );
        let proxy_socket_path = a.sdir.path.join("ssh-agent.sock");
        if let Err(e) = shared.do_forward_inner(
            proxy_socket_path.to_str().unwrap_or(""),
            ssh_agent_expose,
            "ssh-agent",
            true,
        ) {
            bail!("ssh-agent forward: {e}");
        }
    }
    let sign_journal = sign_journal_for_control;
    Ok(SessionControl {
        shared,
        listener,
        handler,
        ssh_agent_expose,
        sign_journal,
    })
}

/// Phase `services` (host part): start each `[[host_services]]` process,
/// wait for readiness and forward its socket. Fail closed on any error;
/// the caller-owned `guard` performs the kill+reap of already-started
/// processes and init when this function returns an error (the guard's
/// `Drop` runs on the `?` unwinding), and `host_pids` collects the
/// `(pid, stop spec)` pairs the teardown phase needs.
fn start_host_services(
    host_services: &[profile::HostService],
    shared: &Arc<Shared>,
    guard: &mut SessionGuard,
    host_pids: &mut Vec<(i32, profile::StopSpec)>,
) -> Result<()> {
    for h in host_services {
        let stop_spec = h.stop.clone().unwrap_or(profile::StopSpec {
            signal: "TERM".into(),
            grace: 5,
        });
        match services::start_host_service(h) {
            Ok(host_pid) => {
                // Register with the guard before the fallible steps, so an
                // error here still kills this process (before init, as
                // before).
                guard.host_pids.push(host_pid);
                // Wait for readiness (fails at once if the service dies).
                // The pid check reaps the child on detection, so an
                // already-reaped pid must leave the guard's kill set: the
                // guard never signals a reaped pid.
                let timeout_secs = h.ready.as_ref().and_then(|r| r.timeout).unwrap_or(15);
                let ready = services::wait_readiness_pid(h, timeout_secs, Some(host_pid));
                match ready {
                    Ok(()) => {}
                    Err(status) if status >= 0 => {
                        guard.host_pids.retain(|p| *p != host_pid);
                        bail!(
                            "host_service {}: exited with status {status} before readiness completed",
                            h.name
                        );
                    }
                    Err(-1) => {
                        bail!(
                            "host_service {}: socket {} does not exist",
                            h.name,
                            h.socket
                        );
                    }
                    Err(-2) => {
                        bail!(
                            "host_service {}: readiness timeout ({}s)",
                            h.name,
                            timeout_secs
                        );
                    }
                    Err(_) => {
                        bail!(
                            "host_service {}: readiness timeout ({}s)",
                            h.name,
                            timeout_secs
                        );
                    }
                }
                // Forward the socket.
                if let Err(e) = shared.do_forward(&h.socket, &h.expose, &h.name) {
                    bail!("host_service {}: forward: {e}", h.name);
                }
                host_pids.push((host_pid, stop_spec));
            }
            Err(e) => {
                bail!("host_service {}: {e}", h.name);
            }
        }
    }
    Ok(())
}

/// Phase `services` (in-sandbox part): start each `[[services]]` entry
/// through the exec helper chain. Readiness is checked with a timeout;
/// on timeout the session fails closed (the guard kills init).
fn start_in_sandbox_services(
    services_: &[profile::Service],
    shared: &Arc<Shared>,
    exec_rules_for_services: &ExecRules,
) -> Result<Vec<ServiceHandle>> {
    let mut service_handles: Vec<ServiceHandle> = Vec::new();
    for s in services_ {
        match services::start_in_sandbox_service(shared, s, exec_rules_for_services) {
            Ok(handle) => {
                // Wait for readiness.
                let timeout_secs = s.ready.as_ref().and_then(|r| r.timeout).unwrap_or(15);
                if let Err(e) = services::wait_service_readiness(shared, s, timeout_secs) {
                    bail!("service {}: readiness: {e}", s.name);
                }
                service_handles.push(handle);
            }
            Err(e) => {
                bail!("service {}: {e}", s.name);
            }
        }
    }
    Ok(service_handles)
}

/// Ready reporting after START: the `--ready-fd` line, then the detach
/// ready line + stdio redirect. On a start failure none of this runs
/// (the early `bail!` paths return first), so nothing is written and the
/// exit status carries it.
fn report_ready(
    args: &RunArgs,
    ready_fd: Option<OwnedFd>,
    sdir: &SessionDir,
    session_id: &str,
    _ssh_agent_expose: &str,
) {
    if let Some(fd) = args.ready_fd {
        // SAFETY: write "ready\n" to caller's fd and close it immediately
        // so that a caller waiting for EOF on the pipe unblocks without waiting
        // for the session to terminate.
        unsafe {
            let _ = libc::write(fd, b"ready\n".as_ptr() as *const _, 6);
            let _ = libc::close(fd);
        }
    }

    // 0.4.1 step 4: a `--detach` child reports readiness through the pipe and
    // redirects its stdio to <session-dir>/supervisor.log (0600). The log is
    // opened from the supervisor (owner uid) after the dir exists, so both the
    // ownership and the mode are hisn's.
    //
    // 0.7.0 Gate B2: the redirect only happens for a detached session.
    // A limits session passes a ready fd (the handshake pipe) for
    // both foreground and detached runs; foreground runs must keep
    // their stdout/stderr (relay_and_wait writes to io::stdout()).
    if let Some(fd) = ready_fd {
        use std::io::Write;
        let raw = fd.as_raw_fd();
        // SAFETY: borrowed write on the ready pipe we own; into_raw_fd below
        // returns ownership to the OwnedFd, which closes it on drop.
        let mut f = unsafe { std::fs::File::from_raw_fd(raw) };
        let _ = writeln!(f, "ready {session_id}");
        let _ = f.into_raw_fd(); // do not close via File; OwnedFd closes it
        if args.detach {
            // Redirect stdout/stderr to the session log. stdin stays as
            // inherited (the child is detached; nothing reads it).
            if let Err(e) = redirect_stdio_to_log(&sdir.path) {
                tracing::warn!("detach: cannot redirect stdio to supervisor.log: {e}");
            }
        }
        // Close the ready pipe write end so the parent's read sees EOF.
        drop(fd);
    }
}

/// Phase `wait` (idle timer part): spawn the idle-expiry timer thread when
/// `idle_timeout` is set. Returns the handle, or `None`.
fn start_idle_timer(
    policy: &ResolvedPolicy,
    shared: &Arc<Shared>,
    pid: i32,
) -> Option<thread::JoinHandle<Option<u64>>> {
    let timeout_s = policy.idle_timeout_s?;
    let sh = Arc::clone(shared);
    // Opened here, on the supervisor thread, while init cannot have been
    // reaped yet (only relay_and_wait below reaps it).
    let target = InitTarget::new(pid);
    Some(thread::spawn(move || {
        let write_state = |state: crate::sessionmeta::State| {
            let _lock = sh.session_json_lock.lock().expect("session_json lock");
            crate::sessionmeta::set_state(&sh.session_dir, state)
        };
        crate::lifecycle::run_idle_timer(
            &*sh,
            &target,
            &crate::lifecycle::SystemClock,
            timeout_s,
            crate::lifecycle::StopPlan::SUPERVISOR,
            &write_state,
        )
    }))
}

/// Phase `teardown`: stop host services (signal + grace then KILL) and
/// in-sandbox services (best-effort signal + grace), in that order.
fn teardown_services(host_pids: &[(i32, profile::StopSpec)], service_handles: &[ServiceHandle]) {
    // Stop host services (DESIGN §17): signal + grace then KILL.
    // Check if the process is already gone before sleeping the full grace (P27).
    for (hpid, stop_spec) in host_pids {
        let sig = control::parse_signal(&stop_spec.signal).unwrap_or(libc::SIGTERM);
        let target = services::HostServiceTarget { pid: *hpid };
        services::stop_and_reap(&target, sig, stop_spec.grace);
    }
    // Stop in-sandbox services (DESIGN §19): best-effort signal + grace.
    // If init has already exited, the kernel has killed everything in the pid
    // ns; the stop is moot but harmless. Check if the service is still alive
    // before sleeping the full grace period (P27).
    for handle in service_handles {
        let sig = control::parse_signal(&handle.stop.signal).unwrap_or(libc::SIGTERM);
        services::stop_and_reap(handle, sig, handle.stop.grace);
    }
}

fn write_s_maps_and_unshare(uid: u32, gid: u32) -> Result<()> {
    sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS)
        .context("unshare(NEWUSER|NEWNS) — unprivileged user namespaces are unavailable")?;
    fs::write("/proc/self/setgroups", "deny").context("S setgroups")?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).context("S uid_map")?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).context("S gid_map")?;
    // Our private copy of the mount tree must not propagate back to the host.
    sys::mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )
    .context("making / private in S")?;
    Ok(())
}

fn open_ns(pid: i32, name: &str) -> Result<OwnedFd> {
    let f = fs::File::open(format!("/proc/{pid}/ns/{name}"))
        .with_context(|| format!("opening ns/{name}"))?;
    Ok(f.into())
}

/// Netns-differs assertion (ADR 0022 decision 2): the supervisor's own
/// netns must differ from the sandbox netns. `sandbox_net` is the fd the
/// supervisor opened before GO (while init was still dumpable); both
/// sides are fstat of open fds, so no `/proc/<pid>/ns/net` read — which
/// the kernel refuses with EACCES after init sets PR_SET_DUMPABLE=0 —
/// is ever involved. Any error (or a missing fd in open mode) refuses
/// to start. Pure comparison is factored for unit tests.
fn check_netns_differs(sandbox_net: &Option<OwnedFd>) -> Result<()> {
    let sandbox = sandbox_net
        .as_ref()
        .context("sandbox has no netns fd in open mode")?;
    let self_net = fs::File::open("/proc/self/ns/net").context("supervisor netns fd")?;
    netns_differs(&self_net, sandbox)
}

/// fstat-based netns comparison: Ok iff the two netns fds are different
/// namespaces (st_dev + st_ino differ). Fails closed on any error.
fn netns_differs(a: &fs::File, b: &OwnedFd) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md_a = a.metadata().context("supervisor netns fstat")?;
    // SAFETY: fstat of another open fd — `libc::fstat` by raw fd; no
    // second File is created, so no double-close.
    let md_b = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        let rc = libc::fstat(b.as_raw_fd(), &mut st);
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("sandbox netns fstat");
        }
        st
    };
    if md_a.dev() == md_b.st_dev && md_a.ino() == md_b.st_ino {
        bail!(
            "refusing to start: supervisor shares the sandbox netns (ino {}); \
             CLONE_NEWNET is missing",
            md_a.ino()
        );
    }
    Ok(())
}

fn bind_socket(path: &Path) -> Result<UnixListener> {
    // Bind under a restrictive umask so the socket is never briefly wider than 0600.
    // SAFETY: umask is process-global but we are single-threaded here.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    // SAFETY: restoring the previous umask.
    unsafe { libc::umask(old) };
    let l = l.with_context(|| format!("binding {}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

fn spawn_helper(mntns: &OwnedFd, ready_fd: Option<i32>) -> Result<HelperClient> {
    let (parent_end, child_end) = sys::socketpair()?;
    // SAFETY: single-threaded at this point; the child runs only `helper_serve`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error()).context("fork helper");
    }
    if pid == 0 {
        drop(parent_end);
        if let Some(rfd) = ready_fd {
            // SAFETY: close caller's ready_fd in helper child so it does not
            // hold the ready pipe open for the session's lifetime.
            unsafe { libc::close(rfd) };
        }
        let ns = mntns.try_clone().expect("dup mntns fd");
        grant::helper_serve(child_end, ns);
    }
    drop(child_end);
    Ok(HelperClient::new(parent_end, pid))
}

/// Fork the exec helper `E` (still single-threaded, like the grant helper).
fn spawn_exec_helper(ctx: ExecContext, ready_fd: Option<i32>) -> Result<ExecClient> {
    let (parent_end, child_end) = sys::socketpair_seqpacket()?;
    let is_open = ctx.policy.network == Network::Open;
    // SAFETY: single-threaded at this point; the child runs only `helper_serve`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error()).context("fork exec helper");
    }
    if pid == 0 {
        drop(parent_end);
        if let Some(rfd) = ready_fd {
            // SAFETY: close caller's ready_fd in helper child so it does not
            // hold the ready pipe open for the session's lifetime.
            unsafe { libc::close(rfd) };
        }
        exec::helper_serve(child_end, ctx);
    }
    drop(child_end);
    // ADR 0022 open mode: E's first message is the exec-tree listener fd.
    // Read it now (before any exec request is sent) and hand it back to
    // the caller via the ExecClient's optional slot.
    let mut client = ExecClient::new(parent_end);
    if is_open {
        // Bounded wait: if E fails to install its filter (old kernel,
        // EBUSY), helper_serve exits without sending and the supervisor
        // must fail closed, not hang forever (review BLOCKING B6).
        let mut pfd = libc::pollfd {
            fd: client.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, 10_000) };
        if pr <= 0 {
            bail!("exec helper did not send its connect-filter listener within 10s");
        }
        let mut buf = vec![0u8; 4096];
        let r = sys::recv_with_fds(client.raw_fd(), &mut buf)
            .context("waiting for exec-tree listener")?;
        if &buf[..r.len] != b"NETLISTENER" || r.fds.len() != 1 {
            bail!("exec helper did not send its connect-filter listener");
        }
        let listener = r.fds.into_iter().next().unwrap();
        client.net_listener = Some(listener);
    }
    // The parent's copies of the namespace fds must not outlive this call.
    drop(ctx);
    Ok(client)
}

// -------------------------------------------------------------- stdio relay

/// Pass stdio through. With a pty: raw mode, bidirectional relay, resize
/// forwarding. Returns the command's exit code.
/// Why a session ended (0.6.3), decided from facts in this order:
/// `idle-expired` (the idle timer stopped it) > `supervisor-signal` (the
/// supervisor itself took TERM/INT/HUP) > `stop-request` (the recorded state
/// is `stopping` or `stopped`: `hisn stop` signals init through the `kill`
/// op, so the supervisor takes no signal of its own) > `command-signal` >
/// `command-exit` > `init-lost` (no status, or init itself died by a signal).
/// 0.7.0 Block 3 adds `oom`: when init died by SIGKILL and `oom_kill`
/// increased since the last watcher tick (plan §4), the caller in
/// `run_session` overrides the cause to `"oom"` — it is not in this
/// function's priority list because it needs the cgroup counters,
/// which this pure function does not read.
///
/// Init never dies from the command's signal: it folds it into `128 + n`
/// (`init::decode_status`) and exits with that code, the same convention
/// `hisn run`/`exec` use. So an exit code in 129..=192 is reported as
/// `command-signal` (the signal is `code - 128`); a program that itself
/// calls `exit(137)` is indistinguishable and is reported the same way.
fn session_end_cause(
    idle_expired: bool,
    supervisor_signal: bool,
    stop_requested: bool,
    detail: Option<init::StatusDetail>,
) -> &'static str {
    if idle_expired {
        "idle-expired"
    } else if supervisor_signal {
        "supervisor-signal"
    } else if stop_requested {
        "stop-request"
    } else {
        match detail {
            Some(init::StatusDetail::Code(c)) if (129..=192).contains(&c) => "command-signal",
            Some(init::StatusDetail::Code(_)) => "command-exit",
            Some(init::StatusDetail::Signal(_)) | None => "init-lost",
        }
    }
}

/// Both states mean `hisn stop` (or idle expiry) was recorded before the end.
fn state_is_stop_request(state: sessionmeta::State) -> bool {
    matches!(
        state,
        sessionmeta::State::Stopping | sessionmeta::State::Stopped
    )
}

/// `oom_kill` from the text of a cgroup `memory.events` file.
fn parse_oom_kill(text: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == "oom_kill").then(|| v.trim().parse().ok())?
    })
}

/// `oom_kill` from a `memory.events` file; `None` when unreadable or absent.
fn read_oom_kill(path: &Path) -> Option<u64> {
    parse_oom_kill(&fs::read_to_string(path).ok()?)
}

/// The supervisor's own cgroup (v2) `memory.events` path.
fn own_memory_events_path() -> PathBuf {
    let rel = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_owned()))
        })
        .unwrap_or_default();
    Path::new("/sys/fs/cgroup")
        .join(rel.trim_start_matches('/'))
        .join("memory.events")
}

/// Read `oom_kill` from the session cgroup's `memory.events`
/// (via the dirfd, no path races). Returns `None` when unreadable.
fn read_oom_kill_from_session(setup: &crate::limits::ScopeSetup) -> Option<u64> {
    read_oom_kill(
        &std::path::PathBuf::from("/proc/self/fd")
            .join(format!("{}/memory.events", setup.session_fd.as_raw_fd())),
    )
}

/// The OOM kills between two reads; `None` when either read failed (the
/// field is then absent from the record, never guessed).
fn oom_kill_delta(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    Some(after?.saturating_sub(before?))
}

/// What `relay_and_wait` saw: init's exit code, how init ended (when the
/// status was read), and the TERM/INT/HUP the supervisor itself took.
struct RelayEnd {
    code: i32,
    detail: Option<init::StatusDetail>,
    signals: Vec<i32>,
}

fn relay_and_wait(
    init_pid: i32,
    master: Option<OwnedFd>,
    tty: bool,
    before_stop_signal: &dyn Fn(),
) -> RelayEnd {
    let handled = [
        libc::SIGTERM,
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGWINCH,
        libc::SIGCHLD,
    ];
    let _ = sig::install(&handled);
    let Ok(old) = sig::block(&handled) else {
        return RelayEnd {
            code: services::reap(init_pid),
            detail: None,
            signals: Vec::new(),
        };
    };
    let mut taken: Vec<i32> = Vec::new();
    let mut detail: Option<init::StatusDetail> = None;

    let raw_guard = if tty { RawTerm::enter(0) } else { None };
    let mut buf = vec![0u8; 16384];
    let mut stdin_open = true;
    let mut status: Option<i32> = None;
    if let Some(m) = &master {
        resize_to(0, m.as_raw_fd());
    }

    loop {
        for s in sig::take_pending() {
            match s {
                libc::SIGWINCH => {
                    if let Some(m) = &master {
                        resize_to(0, m.as_raw_fd());
                    }
                }
                libc::SIGTERM | libc::SIGINT | libc::SIGHUP => {
                    taken.push(s);
                    // B9 (round 2): the detached execs get TERM, then KILL
                    // after 2 s, while their monitors still live; init's exit
                    // kills the whole pid namespace.
                    before_stop_signal();
                    let _ = sys::kill(init_pid, s);
                }
                _ => {}
            }
        }
        let mut st = 0;
        // SAFETY: non-blocking waitpid on our own child.
        let r = unsafe { libc::waitpid(init_pid, &mut st, libc::WNOHANG) };
        if r == init_pid {
            status = Some(init::decode_status(st));
            detail = init::decode_status_detail(st);
        }
        match (&master, status) {
            (None, Some(_)) => break,
            (None, None) => sig::wait(&old),
            (Some(m), _) => {
                let mut fds = [
                    libc::pollfd {
                        fd: m.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: if stdin_open { 0 } else { -1 },
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                match sys::ppoll(&mut fds, &old) {
                    Ok(_) => {}
                    Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                    Err(_) => break,
                }
                if fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                    // SAFETY: reading into our buffer from an fd we own.
                    let n =
                        unsafe { libc::read(m.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                    if n > 0 {
                        let _ = io::stdout().write_all(&buf[..n as usize]);
                        let _ = io::stdout().flush();
                    } else if status.is_some() {
                        break; // child gone and master drained
                    } else if n <= 0 && fds[0].revents & libc::POLLHUP != 0 {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                if stdin_open && fds[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                    // SAFETY: reading stdin into our buffer.
                    let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
                    if n > 0 {
                        // SAFETY: writing our buffer to the pty master.
                        unsafe { libc::write(m.as_raw_fd(), buf.as_ptr().cast(), n as usize) };
                    } else {
                        stdin_open = false;
                    }
                }
                if status.is_some() && fds[0].revents == 0 {
                    break;
                }
            }
        }
    }
    drop(raw_guard);
    RelayEnd {
        code: status.unwrap_or_else(|| services::reap(init_pid)),
        detail,
        signals: taken,
    }
}

pub(crate) fn resize_to(from_fd: RawFd, to_fd: RawFd) {
    // SAFETY: winsize ioctl round-trip with a zeroed buffer.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(from_fd, libc::TIOCGWINSZ, &mut ws) == 0 {
            libc::ioctl(to_fd, libc::TIOCSWINSZ, &ws);
        }
    }
}

/// Puts a tty into raw mode; restores on drop (every exit path).
pub(crate) struct RawTerm {
    fd: RawFd,
    saved: libc::termios,
}

impl RawTerm {
    pub(crate) fn enter(fd: RawFd) -> Option<Self> {
        // SAFETY: termios get/set on a tty fd with zeroed storage.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return None;
            }
            let saved = t;
            libc::cfmakeraw(&mut t);
            if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
                return None;
            }
            Some(Self { fd, saved })
        }
    }
}

impl Drop for RawTerm {
    fn drop(&mut self) {
        // SAFETY: restoring the attributes captured in `enter`.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
    }
}

// ----------------------------------------------------------- client commands

/// The control socket for a session directory given directly, verifying
/// the directory is a real directory owned by the current user.
pub fn socket_for_dir(dir: &Path, session_label: &str) -> Result<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    use std::os::unix::fs::MetadataExt;
    let md = fs::symlink_metadata(dir)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        bail!("session {session_label} directory is not a real directory");
    }
    if md.uid() != uid {
        bail!("session {session_label} belongs to another user");
    }
    Ok(dir.join("control.sock"))
}

/// Locate the control socket of a session or fail with a clear message.
/// Resolve a `--session` argument (id or name) to its control socket.
pub fn socket_for(session_arg: &str) -> Result<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    let roots = session::runtime_roots(std::env::var("XDG_RUNTIME_DIR").ok().as_deref(), uid);
    let reg_root = crate::registry::registry_root(uid);
    let id = session::resolve_session_arg(&roots, &reg_root, session_arg)?;
    let dir = session::find_session(&roots, &id)?;
    socket_for_dir(&dir, session_arg)
}

pub fn client_request(session_arg: &str, req: &Value) -> Result<Value> {
    let sock = socket_for(session_arg)?;
    control::request(&sock, req).with_context(|| format!("talking to session {session_arg}"))
}

pub fn client_request_at(dir: &Path, session_label: &str, req: &Value) -> Result<Value> {
    let sock = socket_for_dir(dir, session_label)?;
    control::request(&sock, req).with_context(|| format!("talking to session {session_label}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ready_fd_writes_line_and_closes_reaching_eof() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two descriptors; CLOEXEC so they do not leak.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (r, w) = (fds[0], fds[1]);
        let d = tempfile::tempdir().unwrap();
        let sdir = SessionDir {
            id: "test-ready".to_string(),
            path: d.path().to_path_buf(),
        };
        let mut args = test_policy_args(PathBuf::new(), d.path().to_path_buf(), vec![]);
        args.ready_fd = Some(w);
        report_ready(&args, None, &sdir, "test-ready", "-");
        // SAFETY: r is a fresh pipe read end we own; report_ready closed w,
        // so reading to end reaches EOF immediately with exactly "ready\n".
        let mut f = unsafe { std::fs::File::from_raw_fd(r) };
        let mut out = String::new();
        f.read_to_string(&mut out).unwrap();
        assert_eq!(out, "ready\n");
    }

    #[test]
    fn turnstile_writer_promptly_acquires_under_reader_load() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let gate = std::sync::Arc::new(super::SpawnGate::new());
        let stop = std::sync::Arc::new(AtomicBool::new(false));

        let mut readers = Vec::new();
        for _ in 0..4 {
            let gate = std::sync::Arc::clone(&gate);
            let stop = std::sync::Arc::clone(&stop);
            readers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _guard = gate.enter_read();
                    drop(_guard);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }));
        }

        // Let the readers get into their loop before the writer contends.
        std::thread::sleep(Duration::from_millis(50));

        let gate_for_writer = std::sync::Arc::clone(&gate);
        let writer = std::thread::spawn(move || {
            let start = Instant::now();
            let _guard = gate_for_writer.enter_write();
            start.elapsed()
        });

        let elapsed = writer.join().expect("writer thread panicked");
        stop.store(true, Ordering::Relaxed);
        for reader in readers {
            reader.join().expect("reader thread panicked");
        }

        assert!(
            elapsed < Duration::from_millis(1000),
            "writer took {elapsed:?} to acquire the turnstile gate under reader load"
        );
    }

    /// 0.7.1 0d: the limits start error contains the
    /// `E_LIMITS_UNAVAILABLE` token exactly once. Exercises the
    /// real error chain: `setup_scope`'s `named()` step error
    /// (limits.rs) formatted through the `anyhow!("{}: {e}", …)`
    /// at the supervisor's setup_scope call site (5188), so
    /// `anyhow` context layering cannot duplicate the token.
    #[test]
    fn limits_start_error_contains_token_exactly_once() {
        use std::path::Path;
        let io_err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "cgroup.subtree_control: No such file or directory",
        );
        // The supervisor wraps setup_scope's error as
        // anyhow!("{}: {e}", E_LIMITS_UNAVAILABLE). Reproduce that
        // exact formatting over a named-step error.
        let named_err = crate::limits::named_for_test(
            "cgroup.subtree_control",
            Path::new("/sys/fs/cgroup/user.slice/cgroup.subtree_control"),
            Err(io_err),
        )
        .unwrap_err();
        let err = anyhow::anyhow!("{}: {named_err}", crate::limits::E_LIMITS_UNAVAILABLE);
        let text = format!("{err}");
        assert_eq!(
            text.matches(crate::limits::E_LIMITS_UNAVAILABLE).count(),
            1,
            "token must appear exactly once in: {text}"
        );
        assert!(
            text.starts_with(crate::limits::E_LIMITS_UNAVAILABLE),
            "token must lead the error: {text}"
        );
    }

    // ---- 0.6.4 A1: detached exec

    /// `classify_peer_pidfd`: only ENOPROTOOPT/EOPNOTSUPP degrade;
    /// ESRCH (peer exited and was reaped before accept) and
    /// everything else fail closed.
    #[test]
    fn classify_peer_pidfd_table() {
        let err = |code| std::io::Error::from_raw_os_error(code);
        // SAFETY: dup of stderr, guarded by assert.
        let raw = unsafe { libc::dup(libc::STDERR_FILENO) };
        assert!(raw >= 0, "dup(stderr) failed");
        // SAFETY: dup returned a valid fd.
        let dup = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        assert!(matches!(
            crate::ssh_agent::classify_peer_pidfd(Ok(dup)),
            crate::ssh_agent::PidfdClass::Pinned(_)
        ));
        assert!(matches!(
            crate::ssh_agent::classify_peer_pidfd(Err(err(libc::ENOPROTOOPT))),
            crate::ssh_agent::PidfdClass::Degraded
        ));
        assert!(matches!(
            crate::ssh_agent::classify_peer_pidfd(Err(err(libc::EOPNOTSUPP))),
            crate::ssh_agent::PidfdClass::Degraded
        ));
        assert!(matches!(
            crate::ssh_agent::classify_peer_pidfd(Err(err(libc::ESRCH))),
            crate::ssh_agent::PidfdClass::Failed
        ));
        assert!(matches!(
            crate::ssh_agent::classify_peer_pidfd(Err(err(libc::EMFILE))),
            crate::ssh_agent::PidfdClass::Failed
        ));
    }

    /// The `validate_walk_pidfd` protocol, exercised with a real
    /// child: a pidfd pinned to a still-alive child keeps the
    /// attribution (covers a detached exec sign); the same child
    /// after exit (pid may be reused) yields unattributed
    /// (covers the exit+pid-reuse case: the dead process's client
    /// is never blamed as the new owner).
    #[test]
    fn after_walk_pidfd_validates_attribution() {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let pid = child.id() as i32;
        // SAFETY: pidfd_open on a live child.
        let pfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(pfd >= 0, "pidfd_open failed");
        // SAFETY: fresh fd from the kernel.
        let pfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(pfd as i32) };
        let alive = (
            crate::ssh_agent::Attribution {
                seat: Some("alice".into()),
                exec_id: Some("e-7".into()),
                attributed: true,
            },
            Some(crate::seats::Role::Owner),
        );
        // Alive child: kept.
        let (a, r) = crate::supervisor::Shared::validate_walk_pidfd(Some(&pfd), alive.clone());
        assert_eq!(a.seat.as_deref(), Some("alice"));
        assert_eq!(a.exec_id.as_deref(), Some("e-7"));
        assert!(a.attributed);
        assert_eq!(r, Some(crate::seats::Role::Owner));
        // Kill the child but do NOT wait: it becomes a zombie.
        // poll(POLLIN) reports a zombie's pidfd readable, so a
        // zombie is dead — the last reviewer concern.
        let mut child = child;
        let _ = child.kill();
        // Give the child a beat to exit (it may still be stopping).
        std::thread::sleep(std::time::Duration::from_millis(50));
        let (a2, r2) = crate::supervisor::Shared::validate_walk_pidfd(Some(&pfd), alive);
        assert!(!a2.attributed);
        assert!(a2.seat.is_none() && a2.exec_id.is_none());
        assert!(r2.is_none());
        let _ = child.wait();
        // None = degraded fallback: kept untouched, as 0.6.7.
        // The value passed is *attributed*, so the assertion
        // distinguishes "kept" from "discarded".
        let (a3, r3) = crate::supervisor::Shared::validate_walk_pidfd(
            None,
            (
                crate::ssh_agent::Attribution {
                    seat: Some("alice".into()),
                    exec_id: Some("e-7".into()),
                    attributed: true,
                },
                Some(crate::seats::Role::Owner),
            ),
        );
        assert!(a3.attributed);
        assert_eq!(a3.seat.as_deref(), Some("alice"));
        assert_eq!(a3.exec_id.as_deref(), Some("e-7"));
        assert_eq!(r3, Some(crate::seats::Role::Owner));
        assert!(AsRawFd::as_raw_fd(&pfd) >= 0);
    }

    fn exec_info(detached: Option<DetachedInfo>) -> ExecInfo {
        ExecInfo {
            pid: 9,
            argv0: "sleep".into(),
            tty: false,
            attach: false,
            started_epoch_s: 1_000,
            detached,
        }
    }

    #[test]
    fn ls_json_lists_detached_execs() {
        let plain = exec_info_json(1, &exec_info(None), "INC", 1_042);
        assert_eq!(
            plain,
            json!({"exec_id":"e-1","pid":9,"argv0":"sleep","tty":false,"attach":false}),
            "a plain exec keeps its v0.6.3 keys exactly"
        );
        let d = exec_info_json(
            2,
            &exec_info(Some(DetachedInfo {
                seat: Some("bob".into()),
            })),
            "INC",
            1_042,
        );
        assert_eq!(d["detached"], true);
        assert_eq!(d["incarnation"], "INC");
        assert_eq!(d["state"], "running");
        assert_eq!(d["seat"], "bob");
        assert_eq!(d["exec_id"], "e-2");
        assert_eq!(d["started_epoch_s"], 1_000);
        assert_eq!(d["age_s"], 42);
        let owner = exec_info_json(
            3,
            &exec_info(Some(DetachedInfo { seat: None })),
            "INC",
            1_042,
        );
        assert!(owner["seat"].is_null());
    }

    #[test]
    fn wedged_exec_blocks_idle_and_reports_oldest_age() {
        let mut t = ExecTable::default();
        assert_eq!(oldest_exec_age_s(t.infos().map(|(_, e)| e), 2_000), None);
        let mut slow = exec_info(None);
        slow.started_epoch_s = 1_000;
        let mut newer = exec_info(Some(DetachedInfo { seat: None }));
        newer.pid = 10;
        newer.started_epoch_s = 1_500;
        t.insert_info(1, slow);
        t.insert_info(2, newer);
        assert_eq!(
            oldest_exec_age_s(t.infos().map(|(_, e)| e), 1_800),
            Some(800)
        );
        assert!(!crate::lifecycle::idle_due(
            false,
            !t.is_empty(),
            1_000,
            9_999,
            60
        ));
        t.remove(1);
        assert_eq!(
            oldest_exec_age_s(t.infos().map(|(_, e)| e), 1_800),
            Some(300)
        );
        t.remove(2);
        assert!(crate::lifecycle::idle_due(
            false,
            !t.is_empty(),
            1_000,
            9_999,
            60
        ));
    }

    #[test]
    fn detached_exec_counts_as_running_for_idle() {
        // `has_running_execs` / `idle_snapshot` read `!exec_table.is_empty()`;
        // a detached exec is registered in that same table (do_exec_common),
        // so it is activity for `idle_due` with no change to lifecycle.rs.
        let mut t = ExecTable::default();
        assert!(t.is_empty());
        t.insert_info(1, exec_info(Some(DetachedInfo { seat: None })));
        assert!(!t.is_empty());
        assert!(!crate::lifecycle::idle_due(
            false,
            !t.is_empty(),
            100,
            10_000,
            60
        ));
        t.remove(1);
        assert!(crate::lifecycle::idle_due(
            false,
            !t.is_empty(),
            100,
            10_000,
            60
        ));
    }

    #[test]
    fn legacy_signal_refuses_detached_exec() {
        let mut t = ExecTable::default();
        t.insert_info(
            1,
            exec_info(Some(DetachedInfo {
                seat: Some("bob".into()),
            })),
        );
        let mut plain = exec_info(None);
        plain.pid = 10;
        t.insert_info(2, plain);
        let m = legacy_signal_refusal(&t, Some(1), None).unwrap();
        assert!(m.contains("e-1") && m.contains("exec-signal"), "{m}");
        assert!(
            legacy_signal_refusal(&t, None, Some(9))
                .unwrap()
                .contains("pid 9")
        );
        // A plain exec and an unknown one are not refused here.
        assert!(legacy_signal_refusal(&t, Some(2), None).is_none());
        assert!(legacy_signal_refusal(&t, Some(77), None).is_none());
        assert!(legacy_signal_refusal(&t, None, Some(10)).is_none());
    }

    #[test]
    fn execsignal_delivers_term_to_group() {
        // The K line a signal sends travels the status socket that the
        // monitor reads (the monitor then kills the program's group; that
        // half is exercised end to end by leak case DX6).
        use std::io::Read;
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut t = ExecTable::default();
        t.insert_info(5, exec_info(Some(DetachedInfo { seat: None })));
        t.set_status(5, OwnedFd::from(a.try_clone().unwrap()), OwnedFd::from(a));
        assert!(table_signal(&t, 5, libc::SIGTERM));
        assert!(!table_signal(&t, 6, libc::SIGTERM), "unknown exec");
        let mut got = [0u8; 5];
        (&b).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"K 15\n");
        assert_eq!(exec::parse_kill("K 15"), Some(libc::SIGTERM));
    }

    #[test]
    fn exec_signal_old_incarnation_refused() {
        use std::sync::Arc;
        let reg = execlog::Registry::default();
        reg.insert(Arc::new(execlog::DetachedExec::new(
            3,
            Some("bob".into()),
            "sleep".into(),
            9,
            "t".into(),
            Arc::default(),
            Arc::default(),
            execlog::ExecState {
                schema: execlog::STATE_SCHEMA.into(),
                incarnation: "I1".into(),
                exec_id: "e-3".into(),
                seat: Some("bob".into()),
                argv0: "sleep".into(),
                started: "t".into(),
                ended: None,
                state: "running".into(),
                exit_code: None,
                signal: None,
                signal_name: None,
                cause: None,
                pid: 9,
                output_open: true,
                stdout: Default::default(),
                stderr: Default::default(),
                supervisor_pid: None,
                supervisor_start: None,
            },
            PathBuf::from("/nonexistent/s.json"),
        )));
        // Live incarnation (explicit or implied): the target is the seat.
        let t = exec_target_of(&reg, "I1", "e-3", None).unwrap();
        assert_eq!(t.seat.as_deref(), Some("bob"));
        assert!(exec_target_of(&reg, "I1", "e-3", Some("I1")).is_some());
        // Another incarnation, an unknown id and a malformed id: no target,
        // so a member's signal is refused (no oracle), D5.
        assert!(exec_target_of(&reg, "I1", "e-3", Some("I0")).is_none());
        assert!(exec_target_of(&reg, "I1", "e-4", None).is_none());
        assert!(exec_target_of(&reg, "I1", "3", None).is_none());
    }

    #[test]
    fn exec_status_refusal_is_journaled() {
        let d = tempfile::tempdir_in("target").unwrap();
        let ws = d.path().join("workspace");
        let journal = Journal::new(ws.clone(), "abcdef0123456789".into());
        let audit = Audit::open(&d.path().join("grants.jsonl")).unwrap();
        let client = authz::ClientRecord {
            principal: None,
            uid: 1000,
            pid: Some(7),
            label: "carol".into(),
            label_source: "seat".into(),
            req_id: None,
            seq: 3,
            seat: Some("carol".into()),
            seat_role: Some(crate::seats::Role::Observer),
        };
        // What `handle` writes on a refusal: `<op>/refused`, seat in `client`.
        for op in [
            authz::Op::ExecStatus,
            authz::Op::ExecOutput,
            authz::Op::ExecSignal,
        ] {
            log_client_record(
                &audit,
                &journal,
                op.name(),
                "refused",
                None,
                None,
                Some("seat carol may not do that"),
                &client,
                false,
            );
        }
        let (records, _) = crate::journal::read_records(&ws);
        let kinds: Vec<&str> = records.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "execstatus/refused",
                "execoutput/refused",
                "execsignal/refused"
            ]
        );
        assert_eq!(records[0].data["authz"]["allow"], false);
        assert_eq!(
            records[0].client.as_ref().and_then(|c| c.seat.as_deref()),
            Some("carol")
        );
    }

    #[test]
    fn legacy_signal_table_knows_detached_execs() {
        let mut t = ExecTable::default();
        t.insert_info(1, exec_info(Some(DetachedInfo { seat: None })));
        t.insert_info(
            2,
            ExecInfo {
                pid: 10,
                ..exec_info(None)
            },
        );
        assert!(t.is_detached(1) && !t.is_detached(2) && !t.is_detached(3));
        assert!(t.pid_is_detached(9) && !t.pid_is_detached(10));
    }

    /// B13: `exec.spawn(` is called from one place in non-test supervisor
    /// code, `do_exec_common`, which both exec modes use. (A guard, not a
    /// proof: a spawn through another name would not be seen.)
    #[test]
    fn only_one_spawn_call_site() {
        let src = include_str!("supervisor.rs");
        let body = &src[..src.find("#[cfg(test)]\nmod tests {").unwrap()];
        let calls: Vec<usize> = body.match_indices("exec.spawn(").map(|(i, _)| i).collect();
        assert_eq!(calls.len(), 1, "exec.spawn( call sites in supervisor.rs");
        let fn_start = body.find("fn do_exec_common(").unwrap();
        assert!(calls[0] > fn_start, "the call is inside do_exec_common");
        let next_fn = body[fn_start + 1..].find("\n    fn ").unwrap() + fn_start;
        assert!(calls[0] < next_fn, "and before the next function");
        // The detached path is a mode of that function, not a second spawn.
        assert!(body.contains("self.do_exec_common(client, req, stdio, mode)"));
        // Nowhere else in the crate starts a process through the helper
        // except the services' in-sandbox start (existing, journal-visible).
        for f in [
            "control.rs",
            "execcli.rs",
            "execlog.rs",
            "authz.rs",
            "main.rs",
        ] {
            let t =
                std::fs::read_to_string(format!("{}/src/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            let t = &t[..t.find("#[cfg(test)]").unwrap_or(t.len())];
            assert!(
                !t.contains("exec.spawn(") && !t.contains(".exec().spawn("),
                "{f}"
            );
        }
    }

    #[test]
    fn plain_exec_exit_record_unchanged() {
        let client = authz::ClientRecord::internal(1000, 7);
        let ident = ExecIdent {
            exec_id: 1,
            pid: 5,
            attach: false,
            detached: None,
        };
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("workspace");
        let journal = Journal::new(dir.clone(), "sess".into());
        journal_exec_exit_record(
            &journal,
            &client,
            Some(&exec::Exit::Code(0)),
            false,
            false,
            3,
            Some(ident),
        );
        let (recs, _) = crate::journal::read_records(&dir);
        let d = &recs.last().unwrap().data;
        for k in ["incarnation", "seat", "cause"] {
            assert!(d.get(k).is_none(), "{k} must not appear on a plain exec");
        }
        assert_eq!(d["exec_id"], "e-1");
    }

    use super::{ClientInfo, ConnRegistry};

    #[test]
    fn netns_differs_same_inode_fails() {
        // Same netns twice -> equal, so the check must refuse (fail
        // closed). Two opens of /proc/self/ns/net share one inode.
        let a = std::fs::File::open("/proc/self/ns/net").unwrap();
        let b: std::os::fd::OwnedFd = a.try_clone().unwrap().into();
        assert!(super::netns_differs(&a, &b).is_err());
    }

    #[test]
    fn netns_differs_own_and_sandbox_like_differ_or_self() {
        // The supervisor's own netns vs itself must be equal (single
        // namespace in this test process). A different namespace is
        // exercised only on the host run; here we assert the equality
        // branch and that check_netns_differs fails closed for None.
        assert!(
            super::netns_differs(
                &std::fs::File::open("/proc/self/ns/net").unwrap(),
                &std::fs::File::open("/proc/self/ns/net").unwrap().into()
            )
            .is_err()
        );
        assert!(super::check_netns_differs(&None).is_err());
    }

    #[test]
    fn bound_socket_accepts_connects_before_serve_starts() {
        // Premise check at the kernel level: the supervisor
        // binds the control listener at publish time, and a
        // client's connect() must complete against a bound but
        // not-yet-served socket (backlog holds it). The
        // session-level regression coverage for the
        // publish-before-bind ordering is the L1c/L24/L35
        // cases in tests/leak/run.sh (fresh detached session
        // then immediate exec), not this test.
        // This test would NOT catch a regression that moved the
        // bind back into start_control; the leak cases do.
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Guard(std::env::temp_dir().join(format!(
            "hisn-bind-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("control.sock");
        let _listener = super::bind_socket(&path).unwrap();
        let stream = std::os::unix::net::UnixStream::connect(&path)
            .expect("connect to a bound-but-unserved socket succeeds");
        drop(stream);
    }

    #[test]
    fn yama_allows_only_a_number_below_two() {
        assert!(super::yama_allows("0"));
        assert!(super::yama_allows("1\n"));
        assert!(!super::yama_allows("2\n"));
        assert!(!super::yama_allows("3"));
        // Not a number: cannot be judged, so refuse.
        assert!(!super::yama_allows(""));
        assert!(!super::yama_allows("garbage"));
        assert!(!super::yama_allows("-1"));
    }

    #[test]
    fn polish2_real_exec_writers_render_one_compact_line() {
        use super::*;
        let d = tempfile::tempdir_in("target").unwrap();
        let journal = Journal::new(d.path().join("workspace"), "abcdef0123456789".into());
        let audit_path = d.path().join("grants.jsonl");
        let audit = Audit::open(&audit_path).unwrap();
        let client = authz::ClientRecord {
            principal: None,
            uid: 1000,
            pid: Some(7),
            label: "local".into(),
            label_source: "flag".into(),
            req_id: Some("r1".into()),
            seq: 7,
            seat: None,
            seat_role: None,
        };
        log_client_record(
            &audit,
            &journal,
            "exec",
            "request",
            Some("sh"),
            None,
            None,
            &client,
            true,
        );
        journal_exec_request_record(
            &journal,
            &client,
            "exec",
            &cap_argv(&["sh".into(), "-c".into(), "echo \u{1b}[31mRED".into()]),
            None,
            false,
        );
        log_client_record(
            &audit,
            &journal,
            "exec",
            "result",
            Some("sh"),
            None,
            Some("ok"),
            &client,
            true,
        );
        journal_exec_exit_record(
            &journal,
            &client,
            Some(&exec::Exit::Code(0)),
            false,
            false,
            120,
            None,
        );
        let (mut records, skipped) = crate::journal::read_records(&d.path().join("workspace"));
        assert_eq!(skipped, 0);
        assert_eq!(records.len(), 4);
        for r in &mut records {
            r.ts = "2026-11-14T12:00:00Z".into();
        }
        assert_eq!(
            crate::journal::render_collapsed(&records),
            vec![
                "2026-11-14T12:00:00Z #1 abcdef01 exec local \"sh\" \"-c\" \"echo \\x1b[31mRED\" exit:0 120ms"
            ]
        );
        let audit_lines = fs::read_to_string(audit_path).unwrap();
        assert_eq!(audit_lines.lines().count(), 2);
        assert!(!audit_lines.contains("argv"));
        assert!(!audit_lines.contains("exec/exit"));
        assert!(!audit_lines.contains("RED"));
    }

    #[test]
    fn detached_exec_request_journals_detach_true() {
        // 0.6.5 (plan 2.9 leftover): a detached exec's `exec/request` journal
        // record carries `detach: true`; a plain exec's does not (compat).
        use super::{cap_argv, journal_exec_request_record};
        let d = tempfile::tempdir_in("target").unwrap();
        let journal = Journal::new(d.path().join("workspace"), "abcdef0123456789".into());
        let client = authz::ClientRecord {
            principal: None,
            uid: 1000,
            pid: Some(7),
            label: "local".into(),
            label_source: "flag".into(),
            req_id: Some("r1".into()),
            seq: 7,
            seat: None,
            seat_role: None,
        };
        journal_exec_request_record(
            &journal,
            &client,
            "exec",
            &cap_argv(&["sleep".into()]),
            None,
            true,
        );
        journal_exec_request_record(
            &journal,
            &client,
            "exec",
            &cap_argv(&["sleep".into()]),
            None,
            false,
        );
        let (records, skipped) = crate::journal::read_records(&d.path().join("workspace"));
        assert_eq!(skipped, 0);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].data["detach"], serde_json::json!(true));
        assert!(records[1].data.get("detach").is_none());
    }

    fn info() -> ClientInfo {
        ClientInfo {
            uid: 1000,
            pid: None,
            label: "connected".into(),
            label_source: "none".into(),
            connected_since: "2026-11-08T00:00:00Z".into(),
        }
    }

    #[test]
    fn every_start_failure_exits_125_with_or_without_detach() {
        // 0.4.1 R1: a failed start exits 125 (EXIT_START_FAILED), never 1.
        // Table over the start-failure kinds the leak suite checks: profile
        // refusal (L26), missing risk_ack (L29), home/persist refusal (L42 R5),
        // service readiness timeout (L41), and a supervisor that dies before
        // reporting. Each arrives as a ready-pipe line; the parent maps every
        // non-ready outcome through start_failure_exit().
        use super::{EXIT_START_FAILED, ReadyReport, parse_ready_report, start_failure_exit};
        let kinds = [
            (
                "untrusted profile",
                "error E_PROFILE_UNTRUSTED: profile under cwd",
            ),
            (
                "missing risk_ack",
                "error E_RISK_ACK_REQUIRED: docker-socket",
            ),
            ("home.persist refusal", "error E_HOME_PERSIST: refused"),
            (
                "service readiness timeout",
                "error service never-ready: readiness timeout (15s)",
            ),
            ("supervisor died before reporting", ""),
            ("unparseable report", "gibberish"),
        ];
        for (kind, line) in kinds {
            let report = parse_ready_report(line);
            assert!(
                matches!(report, ReadyReport::Error(_)),
                "{kind}: a failed start must not parse as ready"
            );
            assert_eq!(
                start_failure_exit(),
                125,
                "{kind}: a failed start must exit 125, not {}",
                start_failure_exit()
            );
        }
        // The child's own failure branch and the parent share the constant.
        assert_eq!(EXIT_START_FAILED, 125, "EXIT_START_FAILED must stay 125");
        // A session that reports ready is not a start failure.
        assert!(matches!(
            parse_ready_report("ready abc123"),
            ReadyReport::Ready(_)
        ));
    }

    #[test]
    fn connect_then_close_returns_to_zero_with_and_without_a_request() {
        // 0.4.1 R2: N connections that close (with or without a request) must
        // leave the registry empty; the count never goes negative or sticks.
        let mut r = ConnRegistry::default();
        for id in 1..=200u64 {
            assert!(r.connect(id, info()));
            if id % 2 == 0 {
                r.update(id, "local", "none", 1000, Some(4242));
            }
            assert_eq!(r.connected(), 1);
            assert!(r.disconnect(id));
            assert_eq!(r.connected(), 0, "count stuck after connection {id}");
        }
        assert!(r.clients.is_empty());
    }

    #[test]
    fn idle_fires_with_a_fake_clock_once_every_connection_is_gone() {
        // 0.4.1 R2 (L61): connections that came and went must not keep the
        // session alive. Drive the registry through connect/close (with and
        // without a request), then ask the production idle predicate with a
        // fake clock: it must hold while a client is connected and fire only
        // after the timeout once the count is back to zero.
        use crate::lifecycle::idle_due;
        const TIMEOUT: u64 = 30;
        let mut r = ConnRegistry::default();
        let mut last_activity: i64 = 1_000;
        for id in 1..=50u64 {
            assert!(r.connect(id, info()));
            if id % 2 == 0 {
                r.update(id, "local", "none", 1000, Some(1));
            }
            // A connected client is never idle, however long it has been.
            assert!(!idle_due(
                r.connected() > 0,
                false,
                last_activity,
                1_000_000,
                TIMEOUT
            ));
            assert!(r.disconnect(id));
            // The disconnect is the last activity (the supervisor bumps it).
            last_activity = 1_000 + id as i64;
        }
        assert_eq!(r.connected(), 0);
        let closed_at = last_activity;
        // Zero clients, no execs: not yet idle inside the window...
        assert!(!idle_due(false, false, closed_at, closed_at + 10, TIMEOUT));
        // ...and idle once the timeout has elapsed from the last disconnect.
        assert!(idle_due(
            false,
            false,
            closed_at,
            closed_at + TIMEOUT as i64 + 1,
            TIMEOUT
        ));
    }

    #[test]
    fn a_second_disconnect_for_the_same_connection_is_a_noop() {
        // Exactly one disconnect per connect: a duplicate must not drive the
        // count negative or remove a later connection's record.
        let mut r = ConnRegistry::default();
        assert!(r.connect(7, info()));
        assert!(r.disconnect(7));
        assert!(!r.disconnect(7));
        assert_eq!(r.connected(), 0);
    }

    #[test]
    fn a_duplicate_connect_does_not_double_count() {
        let mut r = ConnRegistry::default();
        assert!(r.connect(3, info()));
        assert!(!r.connect(3, info()));
        assert_eq!(r.connected(), 1);
        assert!(r.disconnect(3));
        assert_eq!(r.connected(), 0);
    }

    #[test]
    fn a_reused_fd_number_cannot_mis_pair_connections() {
        // The original bug: the kernel reuses a closed fd number, so a record
        // keyed by fd was replaced by the next connection and the wrong close
        // removed it. With ConnId, each connection owns its own record.
        let mut r = ConnRegistry::default();
        assert!(r.connect(10, info())); // fd 3, connection 10
        assert!(r.connect(11, info())); // fd 3 reused, connection 11
        assert_eq!(r.connected(), 2, "a reused fd replaced a live record");
        assert!(r.disconnect(10));
        assert_eq!(r.connected(), 1, "closing 10 removed 11's record");
        assert!(r.disconnect(11));
        assert_eq!(r.connected(), 0);
    }

    #[test]
    fn ready_report_is_parsed_from_the_first_line() {
        use super::{ReadyReport, parse_ready_report};
        assert_eq!(
            parse_ready_report("ready abc123"),
            ReadyReport::Ready("abc123".into())
        );
        assert_eq!(
            parse_ready_report("ready seat-a"),
            ReadyReport::Ready("seat-a".into())
        );
        assert_eq!(
            parse_ready_report("error cannot start: EPERM"),
            ReadyReport::Error("cannot start: EPERM".into())
        );
        assert_eq!(parse_ready_report(""), ReadyReport::Error(String::new()));
        // An unexpected line is treated as an error, never as readiness.
        assert_eq!(
            parse_ready_report("gibberish"),
            ReadyReport::Error("gibberish".into())
        );
        assert_eq!(
            parse_ready_report("ready"),
            ReadyReport::Error("ready".into())
        );
    }

    #[test]
    fn username_comes_from_the_lookup_and_falls_back_with_a_reason() {
        let (n, why) = pick_username(Ok(Some("alice".into())));
        assert_eq!((n.as_str(), why), ("alice", None));
        for bad in [
            "",
            "a:b",
            "a\nroot:x:0:0::/:/bin/sh",
            "a b",
            "a/b",
            "-x",
            &"x".repeat(MAX_USERNAME + 1),
        ] {
            let (n, why) = pick_username(Ok(Some(bad.into())));
            assert_eq!(n, "user", "{bad:?}");
            assert!(why.is_some(), "{bad:?}");
        }
        let (n, why) = pick_username(Ok(None));
        assert_eq!(n, "user");
        assert!(why.unwrap().contains("no passwd entry"));
        let (n, why) = pick_username(Err(io::Error::from_raw_os_error(libc::EIO)));
        assert_eq!(n, "user");
        assert!(why.unwrap().contains("getpwuid_r failed"));
        assert!(valid_username(&"x".repeat(MAX_USERNAME)) && valid_username("a.b_c-d9"));
    }

    #[test]
    fn passwd_name_of_the_current_uid_matches_id_un() {
        // `id -un` is the reference; skip quietly where it is unavailable or
        // the uid has no passwd entry (some CI containers).
        let Ok(out) = std::process::Command::new("id").arg("-un").output() else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let want = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let euid = rustix::process::geteuid().as_raw();
        assert_eq!(
            sys::passwd_name(euid).unwrap().as_deref(),
            Some(want.as_str())
        );
        // An absent uid is Ok(None) (some NSS backends report an error
        // instead); either way it is never a name.
        assert!(!matches!(sys::passwd_name(4_000_000_123), Ok(Some(_))));
    }

    use super::*;
    use crate::policy::Home;

    const SANDBOX_NS: u64 = 4_026_531_836;

    fn authz(
        uid: u32,
        ns: io::Result<u64>,
        tree: io::Result<bool>,
        alive: bool,
    ) -> Result<(), Refuse> {
        authorize_peer(uid, 1000, ns, SANDBOX_NS, tree, alive)
    }

    fn eperm() -> io::Error {
        io::Error::from_raw_os_error(libc::EACCES)
    }

    #[test]
    fn r5_allows_a_same_uid_peer_in_another_pidns() {
        assert_eq!(authz(1000, Ok(SANDBOX_NS + 1), Ok(false), true), Ok(()));
    }

    #[test]
    fn r5_allows_a_host_peer_whose_ns_link_is_unreadable() {
        // The supervisor lives in a child userns: /proc/<host pid>/ns/pid is
        // EACCES for it. Ancestry decides, and says "not in the sandbox".
        assert_eq!(authz(1000, Err(eperm()), Ok(false), true), Ok(()));
    }

    #[test]
    fn r5_refuses_peers_inside_the_sandbox_pidns() {
        // Either signal alone is enough to refuse.
        assert_eq!(
            authz(1000, Ok(SANDBOX_NS), Ok(false), true),
            Err(Refuse::InSandboxPidns)
        );
        assert_eq!(
            authz(1000, Err(eperm()), Ok(true), true),
            Err(Refuse::InSandboxPidns)
        );
        assert_eq!(
            authz(1000, Ok(SANDBOX_NS + 1), Ok(true), true),
            Err(Refuse::InSandboxPidns)
        );
    }

    #[test]
    fn r5_fails_closed_on_missing_facts() {
        // Ancestry undecidable -> refuse, whatever the ns link says.
        assert!(matches!(
            authz(1000, Ok(1), Err(eperm()), true),
            Err(Refuse::Unknown(_))
        ));
        assert!(matches!(
            authz(1000, Err(eperm()), Err(eperm()), true),
            Err(Refuse::Unknown(_))
        ));
        assert!(matches!(
            authz(1000, Ok(1), Ok(false), false),
            Err(Refuse::Unknown(_))
        ));
    }

    #[test]
    fn r5_refuses_other_uids_first() {
        assert_eq!(
            authz(0, Ok(1), Ok(false), true),
            Err(Refuse::WrongUid {
                peer: 0,
                ours: 1000
            })
        );
    }

    #[test]
    fn env_set_redaction_hides_secret_shaped_values() {
        use super::redact_env_set;
        // Real serialized shape from `ResolvedPolicy::to_toml`.
        let toml = "version = \"hisn-policy/v1\"\n\
                    [env]\n\
                    pass = [\"GOFLAGS\"]\n\
                    \n\
                    [env.set]\n\
                    GOFLAGS = \"-mod=mod\"\n\
                    GITHUB_TOKEN = \"ghp_secret\"\n\
                    MY_PASSWORD = \"hunter2\"\n";
        let out = redact_env_set(toml);
        // Every secret-shaped value is gone; the safe one survives.
        assert!(!out.contains("ghp_secret"), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("-mod=mod"), "{out}");
        // The result is valid TOML.
        let v: toml::Value = toml::from_str(&out).expect("redacted TOML parses");
        assert_eq!(v["env"]["set"]["GITHUB_TOKEN"].as_str(), Some("<redacted>"));
        assert_eq!(v["env"]["set"]["MY_PASSWORD"].as_str(), Some("<redacted>"));
        assert_eq!(v["env"]["set"]["GOFLAGS"].as_str(), Some("-mod=mod"));

        // A secret value containing a newline must not leak through a
        // multiline TOML string.
        let ml = "[env.set]\nSECRET_PEM = \"\"\"line1\nline2\n\"\"\"\n";
        let out_ml = redact_env_set(ml);
        assert!(
            !out_ml.contains("line1"),
            "multiline secret leaked: {out_ml}"
        );
        assert!(
            !out_ml.contains("line2"),
            "multiline secret leaked: {out_ml}"
        );
        let v2: toml::Value = toml::from_str(&out_ml).expect("redacted multiline TOML parses");
        assert_eq!(v2["env"]["set"]["SECRET_PEM"].as_str(), Some("<redacted>"));

        // A policy with no secret-shaped keys: values are preserved.
        let clean = "[env.set]\nGOFLAGS = \"-mod=mod\"\n";
        let vc: toml::Value = toml::from_str(&redact_env_set(clean)).unwrap();
        assert_eq!(vc["env"]["set"]["GOFLAGS"].as_str(), Some("-mod=mod"));
    }

    #[test]
    fn open_fd_count_tracks_descriptors() {
        // Forked child: the harness runs tests as threads of one process, so
        // other tests open and close descriptors while this one counts.
        // SAFETY: the child only opens/closes files, counts and `_exit`s.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                let before = open_fd_count().unwrap_or(usize::MAX);
                let f = fs::File::open("/dev/null").unwrap();
                let during = open_fd_count().unwrap_or(0);
                drop(f);
                let after = open_fd_count().unwrap_or(usize::MAX);
                libc::_exit(if during == before + 1 && after == before {
                    0
                } else {
                    1
                });
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            assert_eq!(crate::init::decode_status(st), 0);
        }
    }

    #[test]
    fn holders_serialise_with_kinds() {
        let mut h = BTreeSet::new();
        h.insert(Holder {
            pid: 7,
            kind: HolderKind::Fd,
        });
        h.insert(Holder {
            pid: 7,
            kind: HolderKind::Unknown,
        });
        assert_eq!(
            holders_json(&h),
            json!([{"pid":7,"kind":"fd"},{"pid":7,"kind":"unknown"}])
        );
        assert_eq!(holders_json(&BTreeSet::new()), json!([]));
    }

    fn plan_for(policy: &ResolvedPolicy) -> Vec<mounts::MountOp> {
        let mut f = HostFacts {
            uid: 1000,
            gid: 1000,
            username: "u".into(),
            ..Default::default()
        };
        f.toolchain.insert("/usr".into(), mounts::EntryKind::Dir);
        f.etc.insert("hosts".into(), mounts::EntryKind::File);
        mounts::plan(policy, &f, &[], &[]).unwrap()
    }

    fn policy() -> ResolvedPolicy {
        ResolvedPolicy {
            version: "hisn-policy/v1".into(),
            cwd: "/work/p".into(),
            home: Home::Tmpfs,
            network: Network::None,
            hostname: "hisn".into(),
            ro: vec!["/opt/tc".into()],
            ro_binds: vec![],
            rw: vec![],
            mask: vec![],
            strict_masks: false,
            grantable_rw: vec!["/data/shared".into()],
            env_pass: vec![],
            env_set: Default::default(),
            extra_deny: vec![],
            landlock_scoped: vec![],
            nofile: 1,
            nproc: 1,
            shm: false,
            shm_size: 64,
            tmp_size: 1024,
            rootfs: None,
            nameservers: None,
            idle_timeout_s: None,
            protect_git: crate::policy::ProtectGit::None,
        }
    }

    #[test]
    fn static_rules_come_from_the_plan() {
        let p = policy();
        let r = static_rules(&plan_for(&p), &p, &["/run/user/1000/hisn".into()]);
        assert!(r.static_mounts.contains(&PathBuf::from("/usr")));
        assert!(r.static_mounts.contains(&PathBuf::from("/work/p")));
        assert!(r.static_ro.contains(&PathBuf::from("/usr")));
        assert!(r.static_ro.contains(&PathBuf::from("/etc")));
        assert!(
            !r.static_ro.contains(&PathBuf::from("/work/p")),
            "cwd is rw"
        );
        assert_eq!(r.grantable_rw, vec![PathBuf::from("/data/shared")]);
        assert_eq!(r.runtime_roots, vec![PathBuf::from("/run/user/1000/hisn")]);
        // the plain-directory grantable prefix is not a *mount*
        assert!(!r.static_mounts.contains(&PathBuf::from("/data/shared")));
    }

    #[test]
    fn prepare_refuses_profile_limits_fail_closed() {
        // Gate B1 re-check finding 2/5: profile-only `[limits]`
        // (no CLI flags) must be refused by prepare(), and a
        // profile without `[limits]` yields Limits::none().
        let d = tempfile::tempdir().unwrap();
        let cwd = fs::canonicalize(d.path()).unwrap();
        let mk_args = |profile: Option<String>, memory: Option<String>| RunArgs {
            policy: None,
            profile,
            cwd: Some(cwd.clone()),
            session_id: None,
            name: None,
            network: None,
            allow_host_abstract_sockets: false,
            ssh_agent_socket: None,
            ssh_agent: false,
            ssh_keys: vec![],
            git_sign: false,
            git_user_name: None,
            git_user_email: None,
            quiet_risk: false,
            home_persist: None,
            rootfs_path: None,
            grants: vec![],
            detach: false,
            json: false,
            ready_fd: None,
            command: vec!["true".into()],
            env: vec![],
            env_files: vec![],
            workspace: None,
            memory,
            cpus: None,
            pids: None,
            limits_start_timeout: 30,
            gpu: false,
            gpu_nodes: vec![],
            protect_git: None,
        };
        // Profile with [limits]: merged into Prepared::limits
        // (application is the launcher's job, Block 2).
        let p = d.path().join("lim.toml");
        fs::write(
            &p,
            "version = \"hisn-profile/v1\"\n[policy]\nversion = \"hisn-policy/v1\"\n[limits]\nmemory = \"512M\"\n",
        )
        .unwrap();
        let pr = prepare(&mk_args(Some(p.to_string_lossy().into_owned()), None), 1000).unwrap();
        assert_eq!(pr.limits.memory_bytes, Some(512 * 1024 * 1024));
        assert!(pr.limits.is_requested());
        // CLI-only limits: same merge.
        let pr = prepare(&mk_args(None, Some("512M".into())), 1000).unwrap();
        assert_eq!(pr.limits.memory_bytes, Some(512 * 1024 * 1024));
        // No limits anywhere: Limits::none().
        let p2 = d.path().join("plain.toml");
        fs::write(
            &p2,
            "version = \"hisn-profile/v1\"\n[policy]\nversion = \"hisn-policy/v1\"\n",
        )
        .unwrap();
        let pr = prepare(
            &mk_args(Some(p2.to_string_lossy().into_owned()), None),
            1000,
        )
        .unwrap();
        assert_eq!(pr.limits, crate::limits::Limits::none());
        // Empty [limits] in a profile: ProfileDoc::load rejects it
        // at surface validation before prepare() — assert that the
        // load itself fails (the run path cannot see an empty
        // table), which is what makes the bypass unreachable.
        let p3 = d.path().join("empty.toml");
        fs::write(
            &p3,
            "version = \"hisn-profile/v1\"\n[policy]\nversion = \"hisn-policy/v1\"\n[limits]\n",
        )
        .unwrap();
        assert!(crate::profile::Profile::load(&p3).is_err());
    }

    #[test]
    fn prepare_applies_flags_over_the_policy() {
        let d = tempfile::tempdir().unwrap();
        let cwd = fs::canonicalize(d.path()).unwrap();
        let args = RunArgs {
            policy: None,
            profile: None,
            cwd: Some(cwd.clone()),
            session_id: None,
            name: None,
            network: Some(crate::cli::NetworkArg::Host),
            allow_host_abstract_sockets: false,
            ssh_agent_socket: None,
            ssh_agent: false,
            ssh_keys: vec![],
            git_sign: false,
            git_user_name: None,
            git_user_email: None,
            quiet_risk: false,
            home_persist: None,
            rootfs_path: None,
            grants: vec!["/x:rw".into(), "/y".into()],
            detach: false,
            json: false,
            ready_fd: None,
            command: vec!["true".into()],
            env: vec![],
            env_files: vec![],
            workspace: None,
            memory: None,
            cpus: None,
            pids: None,
            limits_start_timeout: 30,
            gpu: false,
            gpu_nodes: vec![],
            protect_git: None,
        };
        let p = prepare(&args, 1000).unwrap();
        assert_eq!(p.policy.cwd, cwd);
        assert_eq!(p.policy.network, Network::Host);
        assert_eq!(
            p.grants,
            vec![("/x".to_owned(), Mode::Rw), ("/y".to_owned(), Mode::Ro)]
        );
        assert!(p.roots.iter().any(|r| r.ends_with("hisn-1000")));
    }

    #[test]
    fn prepare_protect_git_populates_resolved_policy() {
        let d = tempfile::tempdir().unwrap();
        let cwd = fs::canonicalize(d.path()).unwrap();
        let mut args = test_policy_args(PathBuf::new(), cwd, vec![]);
        args.policy = None;
        args.protect_git = Some(crate::policy::ProtectGit::All);
        let p = prepare(&args, 1000).unwrap();
        assert_eq!(p.policy.protect_git, crate::policy::ProtectGit::All);
    }

    fn test_policy_args(policy: PathBuf, cwd: PathBuf, grants: Vec<String>) -> RunArgs {
        RunArgs {
            policy: Some(policy),
            profile: None,
            cwd: Some(cwd),
            session_id: None,
            name: None,
            network: None,
            allow_host_abstract_sockets: false,
            ssh_agent_socket: None,
            ssh_agent: false,
            ssh_keys: vec![],
            git_sign: false,
            git_user_name: None,
            git_user_email: None,
            quiet_risk: false,
            home_persist: None,
            rootfs_path: None,
            grants,
            detach: false,
            json: false,
            ready_fd: None,
            command: vec!["true".into()],
            env: vec![],
            env_files: vec![],
            workspace: None,
            memory: None,
            cpus: None,
            pids: None,
            limits_start_timeout: 30,
            gpu: false,
            gpu_nodes: vec![],
            protect_git: None,
        }
    }

    #[test]
    fn policy_trust_rejects_file_inside_session_cwd() {
        let d = tempfile::tempdir().unwrap();
        let cwd = d.path().join("ws");
        fs::create_dir_all(&cwd).unwrap();
        let pol = cwd.join("hisn.toml");
        fs::write(
            &pol,
            "version = \"hisn-policy/v1\"\n[session]\nnetwork = \"none\"\n",
        )
        .unwrap();
        let prep = prepare(&test_policy_args(pol, cwd, vec![]), 1000).unwrap();
        let err = check_prepared_trust(&prep).unwrap_err();
        assert!(
            err.to_string().contains("E_PROFILE_UNTRUSTED"),
            "got: {err}"
        );
    }

    #[test]
    fn policy_trust_rejects_symlink_into_rw_grant() {
        let d = tempfile::tempdir().unwrap();
        let (cwd, grant, ext) = (
            d.path().join("ws"),
            d.path().join("grant"),
            d.path().join("ext"),
        );
        for p in [&cwd, &grant, &ext] {
            fs::create_dir_all(p).unwrap();
        }
        let target = grant.join("pol.toml");
        fs::write(
            &target,
            "version = \"hisn-policy/v1\"\n[session]\nnetwork = \"none\"\n",
        )
        .unwrap();
        let link = ext.join("link.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let grants = vec![format!("{}:rw", grant.display())];
        let prep = prepare(&test_policy_args(link, cwd, grants), 1000).unwrap();
        let err = check_prepared_trust(&prep).unwrap_err();
        assert!(
            err.to_string().contains("E_PROFILE_UNTRUSTED"),
            "got: {err}"
        );
    }

    #[test]
    fn policy_trust_allows_external_policy_outside_workspace() {
        let d = tempfile::tempdir().unwrap();
        let (cwd, ext) = (d.path().join("ws"), d.path().join("ext"));
        for p in [&cwd, &ext] {
            fs::create_dir_all(p).unwrap();
        }
        let pol = ext.join("pol.toml");
        fs::write(
            &pol,
            "version = \"hisn-policy/v1\"\n[session]\nnetwork = \"none\"\n",
        )
        .unwrap();
        let prep = prepare(&test_policy_args(pol, cwd, vec![]), 1000).unwrap();
        assert!(check_prepared_trust(&prep).is_ok());
    }

    #[test]
    fn prepare_emits_signing_risk_for_cli_ssh_flags() {
        let d = tempfile::tempdir().unwrap();
        let cwd = d.path().join("ws");
        fs::create_dir_all(&cwd).unwrap();
        let mut args = test_policy_args(PathBuf::new(), cwd, vec![]);
        args.policy = None;
        args.git_sign = true;
        args.ssh_keys = vec!["SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into()];
        let prep = prepare(&args, 1000).unwrap();
        assert!(
            prep.ssh
                .as_ref()
                .is_some_and(|s| s.agent && s.git_sign && s.keys.len() == 1)
        );
        assert!(
            prep.risk_entries
                .iter()
                .any(|e| { e.capability == "ssh-agent" && e.label == profile::RiskLabel::Signing })
        );
    }

    /// Test fake for [`SessionGuard`]: the kill/reap actions are injected
    /// as a closure so the guard's ordering and disarm semantics are
    /// testable without real processes. Production uses the kill+reap
    /// `Drop` impl; the tests below pin its contract through this seam.
    struct FakeGuard {
        init_pid: i32,
        host_pids: Vec<i32>,
        armed: bool,
        log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl FakeGuard {
        fn new(init_pid: i32, log: std::rc::Rc<std::cell::RefCell<Vec<String>>>) -> Self {
            Self {
                init_pid,
                host_pids: Vec::new(),
                armed: true,
                log,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }

        fn cleanup(&self) {
            if !self.armed {
                return;
            }
            for pid in &self.host_pids {
                self.log.borrow_mut().push(format!("kill host {pid}"));
                self.log.borrow_mut().push(format!("reap host {pid}"));
            }
            self.log
                .borrow_mut()
                .push(format!("kill init {}", self.init_pid));
            self.log
                .borrow_mut()
                .push(format!("reap init {}", self.init_pid));
        }
    }

    impl Drop for FakeGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    fn early_return(guard: FakeGuard) -> Result<()> {
        let _held = guard;
        bail!("simulated early return")
    }

    #[test]
    fn recent_exits_cutoff_never_underflows() {
        // `Instant::now() - Duration::from_secs(5)` panics on
        // hosts with <5s uptime. The production path is
        // retain_recent_exits(): a window larger than the uptime
        // must keep every entry, not drop it.
        let now = std::time::Instant::now();
        let mut recent = vec![
            (
                now.checked_sub(std::time::Duration::from_millis(1))
                    .unwrap_or(now),
                1u64,
            ),
            (
                now.checked_sub(std::time::Duration::from_millis(50))
                    .unwrap_or(now),
                2u64,
            ),
        ];
        Shared::retain_recent_exits(&mut recent, now, u64::MAX);
        assert_eq!(recent.len(), 2, "underflow must keep everything");
        // A normal window still prunes old entries.
        let mut old = vec![(
            now.checked_sub(std::time::Duration::from_secs(10))
                .unwrap_or(now),
            3u64,
        )];
        Shared::retain_recent_exits(&mut old, now, 5);
        assert!(old.is_empty());
    }

    #[test]
    fn oom_cause_table() {
        use super::init::StatusDetail::{Code, Signal};
        // OOM kill: folded or direct SIGKILL + seen + not self-initiated.
        assert_eq!(
            super::oom_cause(Some(Signal(9)), true, false, false, false),
            "oom"
        );
        assert_eq!(
            super::oom_cause(Some(Code(137)), true, false, false, false),
            "oom"
        );
        // No increase observed: no override (a self-inflicted
        // `kill -9` / `exit(137)` stays command-signal).
        assert_eq!(
            super::oom_cause(Some(Signal(9)), false, false, false, false),
            "init-lost"
        );
        assert_eq!(
            super::oom_cause(Some(Code(137)), false, false, false, false),
            "command-signal"
        );
        // Self-initiated stops win even with an OOM kill.
        assert_eq!(
            super::oom_cause(Some(Signal(9)), true, true, false, false),
            "stop-request"
        );
        assert_eq!(
            super::oom_cause(Some(Signal(9)), true, false, true, false),
            "idle-expired"
        );
        assert_eq!(
            super::oom_cause(Some(Signal(9)), true, false, false, true),
            "supervisor-signal"
        );
        // A clean exit with an OOM elsewhere in the session is
        // not `oom` (only SIGKILL deaths are eligible).
        assert_eq!(
            super::oom_cause(Some(Code(0)), true, false, false, false),
            "command-exit"
        );
    }

    #[test]
    fn oom_increase_recency_window() {
        use std::time::Duration;
        // The re-read delta wins when it exists (fast foreground
        // OOM within one watcher tick).
        assert!(super::oom_increase_explains_stop(true, None));
        // Watcher tick between death and reap: no new delta, but
        // a kill within the window explains the death.
        assert!(super::oom_increase_explains_stop(
            false,
            Some(Duration::from_millis(200))
        ));
        // Boundary: exactly 1 s still explains.
        assert!(super::oom_increase_explains_stop(
            false,
            Some(Duration::from_secs(1))
        ));
        // An OOM hours ago must not flip a later unrelated
        // kill-9 into `cause: "oom"` (Gate F false positive —
        // the sticky flag did this).
        assert!(!super::oom_increase_explains_stop(
            false,
            Some(Duration::from_secs(3600))
        ));
        assert!(!super::oom_increase_explains_stop(false, None));
    }

    #[test]
    fn guard_cleanup_runs_once_on_early_return() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard = FakeGuard::new(100, log.clone());
        guard.host_pids.push(101);
        // The guard is consumed by an early return: Drop must run cleanup.
        assert!(early_return(guard).is_err());
        assert_eq!(
            *log.borrow(),
            vec![
                "kill host 101",
                "reap host 101",
                "kill init 100",
                "reap init 100",
            ],
            "cleanup runs once on early return, host services before init"
        );
    }

    #[test]
    fn guard_cleanup_never_runs_after_disarm() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard = FakeGuard::new(100, log.clone());
        guard.host_pids.push(101);
        guard.disarm();
        // Success path: the guard is dropped disarmed; no cleanup at all.
        drop(guard);
        assert!(
            log.borrow().is_empty(),
            "disarmed guard must not clean up: {:?}",
            log.borrow()
        );
    }

    #[test]
    fn guard_cleanup_order_is_host_services_before_init() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard = FakeGuard::new(100, log.clone());
        guard.host_pids.push(201);
        guard.host_pids.push(202);
        drop(guard);
        let entries = log.borrow().clone();
        let host_pos = entries
            .iter()
            .position(|e| e == "kill host 201")
            .expect("host kill recorded");
        let init_pos = entries
            .iter()
            .position(|e| e == "kill init 100")
            .expect("init kill recorded");
        assert!(
            host_pos < init_pos,
            "host services killed before init: {entries:?}"
        );
        // Every kill is followed by its reap, in the same order.
        assert_eq!(
            entries,
            vec![
                "kill host 201",
                "reap host 201",
                "kill host 202",
                "reap host 202",
                "kill init 100",
                "reap init 100",
            ]
        );
    }

    #[test]
    fn production_guard_drop_never_panics_even_for_unknown_pids() {
        // The production guard's Drop must never panic (fork-safety rule 6):
        // killing and reaping pids that do not exist is a no-op error, not
        // a panic. This exercises the real Drop impl with a pid the kernel
        // will reject (a very large pid in this process's namespace).
        let mut guard = super::SessionGuard::new(i32::MAX);
        guard.host_pids.push(i32::MAX - 1);
        std::panic::catch_unwind(move || drop(guard))
            .expect("guard Drop must not panic for unknown pids");
    }

    #[test]
    fn run_ready_json_shape() {
        let v = run_ready_json("abc123", Some("seat-a"));
        assert_eq!(v["schema"], "hisn-run/v1");
        assert_eq!(v["id"], "abc123");
        assert_eq!(v["name"], "seat-a");
        assert_eq!(v["state"], "ready");
        assert!(run_ready_json("abc123", None)["name"].is_null());
    }

    // ---- 0.6.3 Block 7: end-of-session and exec diagnostics ----

    #[test]
    fn cause_table_follows_the_documented_order() {
        use super::init::StatusDetail::{Code, Signal};
        let c = super::session_end_cause;
        // idle expiry wins over everything, including the `stopping` state
        assert_eq!(c(true, true, true, Some(Signal(15))), "idle-expired");
        assert_eq!(c(true, false, true, Some(Code(0))), "idle-expired");
        // the supervisor took a signal itself
        assert_eq!(c(false, true, true, Some(Signal(15))), "supervisor-signal");
        // `hisn stop`: the state is stopping/stopped, init got TERM
        assert_eq!(c(false, false, true, Some(Signal(15))), "stop-request");
        assert_eq!(c(false, false, true, Some(Code(0))), "stop-request");
        // the command ended by itself
        // init folds a signal death into 128 + n (init::decode_status)
        assert_eq!(c(false, false, false, Some(Code(137))), "command-signal");
        assert_eq!(c(false, false, false, Some(Code(129))), "command-signal");
        assert_eq!(c(false, false, false, Some(Code(192))), "command-signal");
        assert_eq!(c(false, false, false, Some(Code(128))), "command-exit");
        assert_eq!(c(false, false, false, Some(Code(193))), "command-exit");
        assert_eq!(c(false, false, false, Some(Code(3))), "command-exit");
        // init itself killed by a signal is not the command's doing
        // (0.7.0: the run_session caller may override Signal(9) to
        // "oom" after its synchronous counter re-read — this pure
        // function has no counters and keeps "init-lost").
        assert_eq!(c(false, false, false, Some(Signal(9))), "init-lost");
        assert_eq!(c(false, false, false, None), "init-lost");
    }

    #[test]
    fn cause_stop_request_when_state_stopping_and_stopped() {
        // Both recorded states count as a stop request: `hisn stop` writes
        // `stopping` and may already have written `stopped` when the
        // supervisor reads the state.
        for state in [sessionmeta::State::Stopping, sessionmeta::State::Stopped] {
            assert!(super::state_is_stop_request(state), "{state:?}");
            assert_eq!(
                super::session_end_cause(false, false, true, None),
                "stop-request"
            );
        }
        assert!(!super::state_is_stop_request(sessionmeta::State::Running));
    }

    #[test]
    fn oom_events_parsing_handles_missing_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("memory.events");
        // missing file: no number, no delta
        assert_eq!(super::read_oom_kill(&f), None);
        assert_eq!(super::oom_kill_delta(None, Some(3)), None);
        assert_eq!(super::oom_kill_delta(Some(3), None), None);
        std::fs::write(
            &f,
            "low 0\nhigh 0\nmax 4\noom 2\noom_kill 5\noom_group_kill 0\n",
        )
        .unwrap();
        assert_eq!(super::read_oom_kill(&f), Some(5));
        assert_eq!(super::oom_kill_delta(Some(5), Some(7)), Some(2));
        // the line is absent: absent, not 0
        std::fs::write(&f, "low 0\nhigh 0\n").unwrap();
        assert_eq!(super::read_oom_kill(&f), None);
        // a counter that went down (cgroup recreated) never underflows
        assert_eq!(super::oom_kill_delta(Some(9), Some(2)), Some(0));
    }

    #[test]
    fn exec_records_carry_exec_id_attach_pid() {
        use super::*;
        let d = tempfile::tempdir_in("target").unwrap();
        let journal = Journal::new(d.path().join("workspace"), "abcdef0123456789".into());
        let client = authz::ClientRecord {
            principal: None,
            uid: 1000,
            pid: Some(7),
            label: "local".into(),
            label_source: "flag".into(),
            req_id: Some("r1".into()),
            seq: 7,
            seat: None,
            seat_role: None,
        };
        journal_exec_exit_record(
            &journal,
            &client,
            Some(&exec::Exit::Code(3)),
            false,
            false,
            10,
            Some(ExecIdent {
                exec_id: 4,
                pid: 99,
                attach: true,
                detached: None,
            }),
        );
        let (records, _) = crate::journal::read_records(&d.path().join("workspace"));
        let data = &records[0].data;
        assert_eq!(records[0].kind, "exec/exit");
        assert_eq!(data["exec_id"], "e-4");
        assert_eq!(data["pid"], 99);
        assert_eq!(data["attach"], true);
        assert_eq!(data["exit_code"], 3);
    }

    #[test]
    fn decode_status_detail_splits_code_and_signal() {
        use super::init::{StatusDetail, decode_status, decode_status_detail};
        // exit(3): status 3 << 8; killed by SIGKILL: status 9
        assert_eq!(decode_status_detail(3 << 8), Some(StatusDetail::Code(3)));
        assert_eq!(decode_status_detail(9), Some(StatusDetail::Signal(9)));
        assert_eq!(decode_status(9), 128 + 9, "the folded form is unchanged");
        // a stopped child (0x7f low byte) is neither
        assert_eq!(decode_status_detail(0x137f), None);
    }

    // ---- Item 2: exec/exit record data shape (journal-only) ----

    /// The `exec/exit` data for the three end shapes. Fail-first: before
    /// item 2 there was no exit record at all; the leak case L87 (host)
    /// proves the supervisor wiring end-to-end.
    #[test]
    fn exec_exit_record_carries_code_signal_lost_and_duration() {
        use super::exec;
        use serde_json::json;
        // Code exit.
        let d = super::exit_record_data(
            &authz::ClientRecord {
                uid: 1000,
                pid: Some(7),
                label: "local".into(),
                label_source: "flag".into(),
                req_id: Some("r1".into()),
                principal: None,
                seq: 5,
                seat: None,
                seat_role: None,
            },
            Some(&exec::Exit::Code(3)),
            false,
            false,
            120,
        );
        assert_eq!(d["exit_code"], json!(3));
        assert_eq!(d["lost"], json!(false));
        assert_eq!(d["cancelled"], json!(false));
        assert_eq!(d["duration_ms"], json!(120));
        assert_eq!(d["seq"], json!(5));
        assert!(d.get("signal").is_none());

        // Signal death.
        let d = super::exit_record_data(
            &authz::ClientRecord {
                uid: 1000,
                pid: Some(7),
                label: "local".into(),
                label_source: "flag".into(),
                req_id: None,
                principal: None,
                seq: 6,
                seat: None,
                seat_role: None,
            },
            Some(&exec::Exit::Signal(15)),
            false,
            false,
            250,
        );
        assert_eq!(d["signal"], json!(15));
        assert_eq!(d["signal_name"], json!("TERM"));
        assert!(d.get("exit_code").is_none());

        // Lost (session stop / monitor death): no code, no signal.
        let d = super::exit_record_data(
            &authz::ClientRecord {
                uid: 1000,
                pid: Some(7),
                label: "local".into(),
                label_source: "flag".into(),
                req_id: Some("r9".into()),
                principal: None,
                seq: 9,
                seat: None,
                seat_role: None,
            },
            None,
            true,
            true,
            12_000,
        );
        assert_eq!(d["lost"], json!(true));
        assert_eq!(d["cancelled"], json!(true));
        assert!(d.get("exit_code").is_none());
        assert!(d.get("signal").is_none());
        assert_eq!(d["duration_ms"], json!(12_000));
    }
}
