//! Command-line interface definition (clap derive).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::limits::{CliLimits, validate_cli_limits};

#[derive(Debug, Parser)]
#[command(
    name = "hisn",
    version,
    about = "Rootless, daemonless sandbox for AI coding agents"
)]
pub struct Cli {
    /// Log to stderr (repeat for more detail).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a command inside a new sandbox session.
    /// Boxed: `RunArgs` grew with the 0.7.0 limits flags past
    /// clippy's large-variant threshold.
    Run(Box<RunArgs>),
    /// Add a host path to a running session (supervisor-side mount).
    Grant(GrantArgs),
    /// Remove a previously granted path from a running session.
    Revoke(RevokeArgs),
    /// List sessions, or the grants of one session.
    Ls(LsArgs),
    /// Dump the mount table and resolved policy of a session.
    Inspect(InspectArgs),
    /// Run a command inside a running session (same namespaces and confinement).
    Exec(ExecArgs),
    /// State of a detached exec (0.6.4, protocol revision 4).
    ExecStatus(ExecStatusArgs),
    /// Read the stdout or stderr of a detached exec from a byte offset (0.6.4).
    ExecOutput(ExecOutputArgs),
    /// Signal a detached exec: TERM, INT, KILL or HUP (0.6.4).
    ExecSignal(ExecSignalArgs),
    /// Attach to a session: start an interactive shell in the session's cwd
    /// (0.4.0 step 2). Multiple attaches are peers (same pid namespace, same cwd).
    Attach(AttachArgs),
    /// Signal the sandbox of a session.
    Kill(KillArgs),
    /// Append a note or marker to a session's workspace journal (0.5.0).
    Note(NoteArgs),
    /// Manage workspace seats (0.5.1): named clients with a credential and
    /// a role. Under one Unix user a seat is attribution and a guard
    /// against mistakes, not a security boundary (ADR 0021).
    Seat(SeatArgs),
    /// Query a workspace journal (0.5.0). Reads host-side, so it works for
    /// stopped and pruned sessions too.
    Journal(JournalArgs),
    /// Stop a session: set state stopped, keep the dir, audit the stop
    /// (0.4.0 step 5). The session's shell and execs are terminated.
    Stop(StopArgs),
    /// Report host capabilities required by hisn.
    Check(CheckArgs),
    /// Print the `hisn-capabilities/v1` object: version, protocol revision
    /// and the stable feature list with availability and reasons.
    Capabilities(CapabilitiesArgs),
    /// Policy utilities.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Profile utilities (hisn-profile/v1).
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Rootfs store management (0.3.2).
    Rootfs {
        #[command(subcommand)]
        command: RootfsCommand,
    },
    /// 0.7.0: run the supervisor inside a transient user scope
    /// (Mechanism S). Hidden: only the limits launcher in `run`
    /// invokes this, via `systemd-run --scope -- <self>
    /// __supervisor-inner …`. The full `run` arguments travel as
    /// `--args-json` (JSON of `RunArgs`); declared `--env`
    /// values are redirected to a 0600 env file and never appear
    /// in any argv (same rule as `--env-file`).
    #[command(hide = true, alias = "__supervisor-inner")]
    SupervisorInner(SupervisorInnerArgs),
}

/// Arguments of the hidden `__supervisor-inner` entry (0.7.0).
#[derive(Debug, Args)]
pub struct SupervisorInnerArgs {
    /// JSON of the original `RunArgs` (with `env` emptied and the
    /// values appended to `env_files` by the launcher).
    #[arg(long)]
    pub args_json: String,
    /// The session id resolved by the launcher (forced).
    #[arg(long)]
    pub session_id: String,
    /// Handshake fd number (non-CLOEXEC, survives the execs).
    #[arg(long, value_name = "FD")]
    pub ready_fd: i32,
    /// The caller's real stderr fd (dup'ed by the launcher), for
    /// restoring onto fd 2 after startup (Gate B2 round 2). `-1`
    /// for detached sessions: report_ready redirects stdio to
    /// supervisor.log instead (fd-ownership review, 8f401e1).
    #[arg(long, value_name = "FD", allow_hyphen_values = true)]
    pub orig_stderr_fd: i32,
    /// Global verbosity, forwarded by the launcher.
    #[arg(long, default_value_t = 0)]
    pub verbose: u8,
}

#[derive(Debug, Subcommand)]
pub enum RootfsCommand {
    /// Import a rootfs from a tar archive or Docker image.
    Import(ImportArgs),
    /// List rootfs images in the store.
    List {
        /// Print `{"schema":"hisn-rootfs-list/v1","rootfs":[...]}` (0.6.3).
        #[arg(long)]
        json: bool,
    },
    /// Print the path of a named rootfs.
    Path { name: String },
    /// Remove a rootfs from the store.
    Rm { name: String },
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Rootfs store name (validated: [A-Za-z0-9._-]{1,64}).
    pub name: String,
    /// Import from a tar archive (file or - for stdin).
    #[arg(long)]
    pub from_tar: Option<PathBuf>,
    /// Import from a Docker image (execs docker create + export + rm).
    #[arg(long)]
    pub from_image: Option<String>,
    /// Overwrite an existing rootfs with the same name.
    #[arg(long)]
    pub replace: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum NetworkArg {
    None,
    Host,
    Open,
}

#[derive(Debug, Args, serde::Serialize, serde::Deserialize)]
pub struct RunArgs {
    /// Policy file (hisn-policy/v1 TOML). Built-in defaults if omitted.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Profile file or built-in name (hisn-profile/v1 envelope). Mutually
    /// exclusive with `--policy`.
    #[arg(long)]
    pub profile: Option<String>,
    /// Working directory (mounted rw at the identical path). Overrides the policy.
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Session id (default: random).
    #[arg(long)]
    pub session_id: Option<String>,
    /// Human name for the session (unique per user; letters, digits, '.',
    /// '_', '-', no leading '.'). Use it with --session everywhere.
    #[arg(long)]
    pub name: Option<String>,
    /// Network mode override.
    #[arg(long, value_enum)]
    pub network: Option<NetworkArg>,
    /// Accept `network = "host"` even without Landlock abstract-socket scoping.
    #[arg(long)]
    pub allow_host_abstract_sockets: bool,
    /// Caller-provided ssh-agent socket (0.6.7): proxy this agent instead
    /// of the host's `SSH_AUTH_SOCK`. Requires `--ssh-agent`, `--ssh-key`,
    /// `--git-sign`, or `[ssh] agent = true`; wins over `[ssh] socket`.
    /// Absolute path only.
    #[arg(long = "ssh-agent-socket", value_name = "PATH")]
    pub ssh_agent_socket: Option<String>,
    /// Enable the sign-only T1 SSH agent proxy without needing a profile.
    #[arg(long)]
    pub ssh_agent: bool,
    /// Allowlisted SSH key (`SHA256:...`, inline OpenSSH public key, or host `.pub` path). Repeatable; implies `--ssh-agent`.
    #[arg(long = "ssh-key", value_name = "SPEC")]
    pub ssh_keys: Vec<String>,
    /// Enable zero-clobber SSH Git commit/tag signing via `GIT_CONFIG_*`. Implies `--ssh-agent`.
    #[arg(long)]
    pub git_sign: bool,
    /// Explicit Git `user.name` injected via `GIT_CONFIG_*`.
    #[arg(long = "git-user-name", value_name = "NAME")]
    pub git_user_name: Option<String>,
    /// Explicit Git `user.email` injected via `GIT_CONFIG_*`.
    #[arg(long = "git-user-email", value_name = "EMAIL")]
    pub git_user_email: Option<String>,
    /// Active .git tamper protection inside cwd (hooks: mask .git/hooks; all: mask .git/hooks + ro-bind .git/config).
    #[arg(
        long,
        value_name = "MODE",
        num_args = 0..=1,
        default_missing_value = "all",
        require_equals = true
    )]
    pub protect_git: Option<crate::policy::ProtectGit>,
    /// Suppress risk label output on start.
    #[arg(long)]
    pub quiet_risk: bool,
    /// Persistent home directory (absolute path; ~ allowed). Overrides the
    /// profile's `[home] persist`.
    #[arg(long, value_name = "PATH")]
    pub home_persist: Option<String>,
    /// Rootfs directory (absolute path). Overrides the profile's `[rootfs] path`.
    #[arg(long, value_name = "DIR")]
    pub rootfs_path: Option<PathBuf>,
    /// Initial grant, `PATH[:ro|rw]` (default ro). Repeatable.
    #[arg(long = "grant", value_name = "PATH[:ro|rw]")]
    pub grants: Vec<String>,
    /// Declare a session env var `K=V` (applied to every exec/attach; cannot
    /// be overridden by a request). Computed names (HOME, USER, LOGNAME,
    /// cache vars) are refused. Repeatable.
    #[arg(long = "env", value_name = "K=V")]
    pub env: Vec<String>,
    /// Workspace name (0.5.0). The session belongs to this workspace: its
    /// state (the journal) is kept under
    /// `$XDG_STATE_HOME/hisn/workspaces/<id>/`, never inside the working
    /// tree. Without it, the workspace is derived from the canonical cwd.
    #[arg(long, value_name = "NAME")]
    pub workspace: Option<String>,
    /// Read session env from a file of `KEY=VALUE` lines (blank lines and lines
    /// starting with `#` are ignored). Values are validated exactly like
    /// `--env`; use this (not `--env K=V`) for secret-shaped values so they do
    /// not appear in `/proc/<pid>/cmdline` (0.4.1). Repeatable.
    #[arg(long = "env-file", value_name = "PATH")]
    pub env_files: Vec<PathBuf>,
    /// Session cgroup limits (0.7.0): memory size (`<digits>K|M|G`,
    /// minimum 64M). Wins over the profile's `[limits] memory`.
    /// A session that cannot apply the requested limits does not
    /// start (exit 125, `E_LIMITS_UNAVAILABLE`).
    #[arg(long, value_name = "SIZE")]
    pub memory: Option<String>,
    /// Session cgroup limits (0.7.0): CPU count as a float
    /// (`0.01..1024`), written as `cpu.max "<quota> 100000"`.
    /// Wins over the profile's `[limits] cpus`.
    #[arg(long, value_name = "CPUS")]
    pub cpus: Option<f64>,
    /// Session cgroup limits (0.7.0): maximum number of processes
    /// in the session cgroup (minimum 16). Wins over the profile's
    /// `[limits] pids`.
    #[arg(long, value_name = "PIDS")]
    pub pids: Option<u64>,
    /// Timeout in seconds waiting for a limits-scoped session to start (1..=600, default 30).
    #[arg(long, value_name = "SECS", default_value = "30")]
    pub limits_start_timeout: u64,
    /// ROCm GPU passthrough (0.7.1, ADR 0025): expose `/dev/kfd`
    /// and all `/dev/dri/renderD*` nodes to the sandbox. Fail-closed:
    /// a session that cannot expose the GPU does not start (exit
    /// 125, `E_GPU_UNAVAILABLE`).
    #[arg(long)]
    pub gpu: bool,
    /// ROCm GPU passthrough (0.7.1): expose only this render node
    /// (repeatable, e.g. `--gpu-node renderD128`). Implies `--gpu`.
    /// Wins over the profile's `[gpu] render_nodes`.
    #[arg(long = "gpu-node", value_name = "NODE")]
    pub gpu_nodes: Vec<String>,
    /// Start the session without a command: PID 1 only reaps, and the
    /// session lives until `hisn kill` / SIGTERM. Use `hisn exec` to run things in it.
    #[arg(long)]
    pub detach: bool,
    /// With --detach: print `{"schema":"hisn-run/v1",...}` on success and a
    /// `hisn-error/v1` object on stderr on failure (0.6.3).
    #[arg(long, requires = "detach")]
    pub json: bool,
    /// After the session is ready, write "ready\n" to this fd and close it.
    /// For programmatic readiness (Wakil); works with and without --detach.
    #[arg(long, value_name = "FD")]
    pub ready_fd: Option<i32>,
    /// Command and arguments (required unless `--detach`).
    #[arg(last = true, value_name = "CMD")]
    pub command: Vec<String>,
}

impl RunArgs {
    /// `--detach` and a command are mutually exclusive; one of them is required.
    /// `--profile` and `--policy` are mutually exclusive.
    pub fn check_command(&self) -> Result<(), String> {
        match (self.detach, self.command.is_empty()) {
            (true, false) => return Err(
                "--detach starts a session without a command; run commands in it with `hisn exec`"
                    .to_string(),
            ),
            (false, true) => return Err("a command is required (or use --detach)".to_string()),
            _ => {}
        }
        if self.profile.is_some() && self.policy.is_some() {
            return Err(
                "E_PROFILE_POLICY: --profile and --policy are mutually exclusive".to_string(),
            );
        }
        // `--workspace` names a workspace, never a path: strict charset,
        // refused here so a name like `../x` or an absolute path can never
        // reach the supervisor (item 4).
        if let Some(w) = &self.workspace
            && !crate::workspace::is_valid_workspace_name(w)
        {
            return Err(format!(
                "invalid --workspace name {w:?} (allowed: [A-Za-z0-9._-]{{1,64}}, no leading '.')"
            ));
        }
        // 0.6.7: a caller-provided agent socket must be absolute; it is
        // checked against the profile by the supervisor.
        if let Some(p) = &self.ssh_agent_socket
            && !p.starts_with('/')
        {
            return Err("--ssh-agent-socket must be an absolute path".to_string());
        }
        for (flag, val) in [
            ("--git-user-name", self.git_user_name.as_deref()),
            ("--git-user-email", self.git_user_email.as_deref()),
        ] {
            if let Some(v) = val
                && (v.trim().is_empty() || v.contains(['\0', '\r', '\n']))
            {
                return Err(format!("{flag} must be a non-empty single line"));
            }
        }
        // 0.7.0: `run --memory/--cpus/--pids` use the same grammar
        // and bounds as the profile `[limits]` keys (plan §5).
        // Application is fail-closed in `prepare`/the launcher
        // (E_LIMITS_UNAVAILABLE, exit 125) — validity is checked
        // here, applicability by the cgroup setup.
        let cli = CliLimits {
            memory: self.memory.clone(),
            cpus: self.cpus,
            pids: self.pids,
        };
        if let Some(first) = validate_cli_limits(&cli).into_iter().next() {
            return Err(first);
        }
        // 0.7.1: `--gpu-node` names use the same grammar as the
        // profile's `[gpu] render_nodes` (`^renderD[0-9]+$`), so
        // no path component can be smuggled in.
        if let Some(first) = crate::gpu::validate_cli_gpu_nodes(&self.gpu_nodes)
            .into_iter()
            .next()
        {
            return Err(first);
        }
        if let Some(rfd) = self.ready_fd {
            if rfd < 3 {
                return Err("invalid --ready-fd: must be >= 3".to_string());
            }
            // SAFETY: fcntl F_GETFD queries the file descriptor table without side effects.
            let open = unsafe { libc::fcntl(rfd, libc::F_GETFD) >= 0 };
            if !open {
                return Err(format!(
                    "invalid --ready-fd {rfd}: not an open file descriptor"
                ));
            }
        }
        if !(1..=600).contains(&self.limits_start_timeout) {
            return Err(format!(
                "invalid --limits-start-timeout {}: must be between 1 and 600 seconds",
                self.limits_start_timeout
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    #[arg(long)]
    pub session: String,
    /// Working directory inside the sandbox (default: the session's cwd).
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// `K=V`, repeatable. Only keys the policy lists in `env.pass` are accepted;
    /// anything else rejects the request.
    #[arg(long = "env", value_name = "K=V")]
    pub env: Vec<String>,
    /// Run on a pty (allocated here, never the caller's own terminal).
    #[arg(long, conflicts_with = "no_tty")]
    pub tty: bool,
    /// Non-interactive: no pty. Combined with `--stdin-limit`, the caller's
    /// stdin is passed through a capped relay; otherwise stdin is /dev/null.
    /// Stdout and stderr are passed through pipes that the client copies to
    /// its own stdout and stderr, so the sandbox never receives a descriptor
    /// for the caller's terminal.
    #[arg(long = "no-tty", conflicts_with = "tty")]
    pub no_tty: bool,
    /// Pass the caller's stdin to the command (opt-in, 0.6.5). Requires
    /// `--no-tty`; conflicts with `--tty` and `--detach`. The relay stops
    /// after this many bytes; exceeding it ends the exec with exit 125 and
    /// E_TOO_LARGE instead of silently truncating.
    #[arg(long = "stdin-limit", value_name = "BYTES", requires = "no_tty", conflicts_with_all = ["tty", "detach"])]
    pub stdin_limit: Option<u64>,
    /// Run detached (0.6.4, protocol revision 4): the command starts with no
    /// client stdio, keeps running after this command exits, and is read
    /// with `hisn exec-status|exec-output|exec-signal`. Prints the exec id
    /// and incarnation as one JSON object.
    #[arg(long, conflicts_with_all = ["tty", "no_tty"])]
    pub detach: bool,
    /// Label for this client in the audit log (default: derived from SSH or
    /// "local"). Same as `hisn attach --client` (0.4.1).
    #[arg(long)]
    pub client: Option<String>,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    /// Never a command-line credential value.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
    /// Command and arguments.
    #[arg(last = true, required = true, value_name = "CMD")]
    pub command: Vec<String>,
}

/// `hisn exec-status` (0.6.4).
#[derive(Debug, Args)]
pub struct ExecStatusArgs {
    #[arg(long)]
    pub session: String,
    /// Exec id as printed by `exec --detach` (`e-N`).
    #[arg(long, value_name = "ID")]
    pub exec: String,
    /// Incarnation of the exec (default: the session's current one).
    #[arg(long)]
    pub incarnation: Option<String>,
    /// Print the `hisn-exec-state/v1` object.
    #[arg(long)]
    pub json: bool,
    /// Label for this client in the audit log.
    #[arg(long)]
    pub client: Option<String>,
    /// Seat credential file (`-` reads one line from stdin); or `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

/// `hisn exec-output` (0.6.4).
#[derive(Debug, Args)]
pub struct ExecOutputArgs {
    #[arg(long)]
    pub session: String,
    #[arg(long, value_name = "ID")]
    pub exec: String,
    #[arg(long)]
    pub incarnation: Option<String>,
    /// `stdout` (default) or `stderr`.
    #[arg(long, value_enum, default_value = "stdout")]
    pub stream: OutputStream,
    /// Absolute byte offset to read from (default 0). An offset older than
    /// the kept tail starts at the oldest kept byte and says so.
    #[arg(long, default_value_t = 0)]
    pub offset: u64,
    /// Print the reply object (data as base64) instead of raw bytes.
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

impl OutputStream {
    pub fn as_str(self) -> &'static str {
        match self {
            OutputStream::Stdout => "stdout",
            OutputStream::Stderr => "stderr",
        }
    }
}

/// `hisn exec-signal` (0.6.4).
#[derive(Debug, Args)]
pub struct ExecSignalArgs {
    #[arg(long)]
    pub session: String,
    #[arg(long, value_name = "ID")]
    pub exec: String,
    #[arg(long)]
    pub incarnation: Option<String>,
    /// TERM, INT, KILL or HUP.
    #[arg(long, value_enum)]
    pub signal: ExecSignalName,
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExecSignalName {
    #[value(name = "TERM")]
    Term,
    #[value(name = "INT")]
    Int,
    #[value(name = "KILL")]
    Kill,
    #[value(name = "HUP")]
    Hup,
}

impl ExecSignalName {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecSignalName::Term => "TERM",
            ExecSignalName::Int => "INT",
            ExecSignalName::Kill => "KILL",
            ExecSignalName::Hup => "HUP",
        }
    }
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Session name or id.
    #[arg(long)]
    pub session: String,
    /// Working directory inside the sandbox (default: the session's cwd).
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Label for this client in the audit log (default: derived from SSH or "local").
    #[arg(long)]
    pub client: Option<String>,
    /// Seat credential file (0.5.1). `-` is not supported here: attach
    /// uses stdin as its terminal.
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

/// Parse `K=V` (the value may contain `=`; the name must be non-empty).
pub fn parse_env_spec(spec: &str) -> Result<(String, String), String> {
    match spec.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_owned(), v.to_owned())),
        _ => Err(format!("expected K=V, got {spec:?}")),
    }
}

/// Parse a `--env-file` body into `K=V` pairs. Blank lines and lines whose
/// first non-space character is `#` are ignored. Each other line must be a
/// `K=V` (validated exactly like `--env`). Returns an error naming the line
/// number on a bad line.
pub fn parse_env_file(body: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, raw) in body.lines().enumerate() {
        let line = raw.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (k, v) = parse_env_spec(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        out.push((k, v));
    }
    Ok(out)
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    #[arg(long)]
    pub session: String,
    /// Print the raw control-socket response (JSON) instead of text.
    #[arg(long)]
    pub json: bool,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct GrantArgs {
    #[arg(long)]
    pub session: String,
    /// Absolute host path.
    pub path: PathBuf,
    /// Grant read-write (default read-only).
    #[arg(long)]
    pub rw: bool,
    /// Also expose mounts below the directory.
    #[arg(long)]
    pub recursive: bool,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    #[arg(long)]
    pub session: String,
    pub path: PathBuf,
    /// Kill every sandbox process except init after detaching (hard guarantee).
    #[arg(long)]
    pub hard: bool,
    /// Kill processes found holding the mount open (soft revoke only).
    #[arg(long)]
    pub kill_holders: bool,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Restrict `ls`/`--prune`/`--purge`/`--dry-run` to this single runtime
    /// root directory instead of every candidate root.
    #[arg(long, value_name = "DIR")]
    pub runtime_root: Option<PathBuf>,
    #[arg(long)]
    pub session: Option<String>,
    /// Print JSON instead of text.
    #[arg(long)]
    pub json: bool,
    /// Remove stale session directories (no live supervisor).
    #[arg(long)]
    pub prune: bool,
    /// Remove stale session directories without archiving (0.4.0 step 5).
    #[arg(long)]
    pub purge: bool,
    /// With --prune: only prune stopped/crashed sessions whose name starts
    /// with this prefix. Unnamed sessions never match a prefix (0.4.1).
    #[arg(long, value_name = "PREFIX")]
    pub name_prefix: Option<String>,
    /// With --prune: list the sessions that would be pruned, removing nothing
    /// (0.4.1).
    #[arg(long)]
    pub dry_run: bool,
    /// Seat credential file (0.5.1), for `ls --session S`. Alternatively
    /// `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct KillArgs {
    #[arg(long)]
    pub session: String,
    #[arg(long, default_value = "TERM")]
    pub signal: String,
    /// Guard against a recycled session name: require the target session's
    /// incarnation to match this value (revision 5).
    #[arg(long, value_name = "ID")]
    pub incarnation: Option<String>,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StopArgs {
    /// Session name or id.
    #[arg(long)]
    pub session: String,
    /// Guard against a recycled session name: require the target session's
    /// incarnation to match this value (revision 5).
    #[arg(long, value_name = "ID")]
    pub incarnation: Option<String>,
    /// Seat credential file (0.5.1); `-` reads one line from stdin (0.6.3).
    /// Alternatively `HISN_SEAT_TOKEN`.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
    /// Print a `hisn-stop/v1` object on stdout and, on failure, a
    /// `hisn-error/v1` object on stderr. Exit statuses are unchanged (0.6.3).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct NoteArgs {
    /// Session name or id.
    #[arg(long)]
    pub session: String,
    /// Record a marker instead of a note.
    #[arg(long)]
    pub marker: bool,
    /// The text. `-` reads it from stdin.
    pub text: String,
    /// Seat credential (0.5.1), from `HISN_SEAT_TOKEN` or a file. Never a
    /// command-line value; never passed into a session's environment.
    #[arg(long, value_name = "PATH")]
    pub seat_token_file: Option<PathBuf>,
}

/// The `seat` subcommand (0.5.1, ADR 0021).
#[derive(Debug, Args)]
pub struct SeatArgs {
    /// The workspace to manage: a workspace name or id, or a session whose
    /// workspace is used. Without either, the current directory's workspace.
    #[arg(long, value_name = "WORKSPACE")]
    pub workspace: Option<String>,
    /// Session name or id whose workspace is managed.
    #[arg(long)]
    pub session: Option<String>,
    /// Print a JSON object (`hisn-seat/v1`, `hisn-seat-list/v1`) and, on
    /// failure, a `hisn-error/v1` object on stderr (0.6.3). `seat add` then
    /// carries the credential in the object instead of on its own line.
    /// May be given before or after the subcommand.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub op: SeatOp,
}

#[derive(Debug, Subcommand)]
pub enum SeatOp {
    /// Create a seat. Prints the credential once; it cannot be shown again.
    Add {
        /// Seat name (letters, digits, '.', '_', '-', no leading '.').
        name: String,
        /// Role: owner, member (default) or observer.
        #[arg(long, value_name = "ROLE")]
        role: Option<String>,
        /// Optional expiry, RFC 3339 UTC (e.g. 2027-01-01T00:00:00Z).
        #[arg(long, value_name = "TIMESTAMP")]
        expires: Option<String>,
    },
    /// List the workspace seats (names and roles, never credentials).
    Ls,
    /// Change a seat's role.
    SetRole {
        name: String,
        #[arg(value_name = "ROLE")]
        role: String,
    },
    /// Revoke a seat: its credential is refused from the next request on.
    Revoke { name: String },
}

#[derive(Debug, Args)]
pub struct JournalArgs {
    /// The workspace to query (a workspace name or id). Without it, the
    /// workspace is derived from the current directory's canonical path.
    #[arg(long)]
    pub workspace: Option<String>,
    /// Session id or name (live metadata, then persistent workspace markers).
    #[arg(long)]
    pub session: Option<String>,
    /// Only records of this server-set seat (0.5.1); for records without a
    /// seat field, of this client label (the 0.5.0 behaviour).
    #[arg(long)]
    pub seat: Option<String>,
    /// Select a raw kind; readable --kind exec selects the exec family.
    #[arg(long)]
    pub kind: Option<String>,
    /// Only records at or after this RFC 3339 timestamp.
    #[arg(long)]
    pub since: Option<String>,
    /// Show the newest N displayed events; with --json, N raw records.
    #[arg(long, value_name = "N")]
    pub last: Option<usize>,
    /// Only records with a sequence number (`wseq`) greater than N, checked
    /// to be contiguous (0.6.3). Exit 3 when N is ahead of the newest record
    /// (the journal was reset), exit 4 when the records have a hole. Exit 5
    /// is unused and reserved. With `--wait` (0.6.7) the command blocks
    /// until a matching record arrives instead of printing nothing.
    #[arg(long, value_name = "N", conflicts_with = "info")]
    pub after_wseq: Option<u64>,
    /// Block until at least one record with `wseq` greater than
    /// `--after-wseq` matches the other filters, then print it like the
    /// non-wait path and exit 0. Give SECS to give up after that many
    /// seconds (exit 6, `E_WAIT_TIMEOUT`); without SECS wait
    /// indefinitely. With `--session`, a `session/stop` for that session
    /// ends the wait too: exit 0 when records arrived, otherwise exit 7
    /// (`E_WAIT_SESSION_ENDED`). A stop record written before the wait
    /// began, or a session that died without writing one, is not
    /// detected — the wait then ends only by timeout. Requires
    /// `--after-wseq`. Works with `--json` and `--session`.
    #[arg(long, value_name = "SECS", requires = "after_wseq", num_args = 0..=1,
          conflicts_with = "info")]
    pub wait: Option<Option<u64>>,
    /// Print `{"schema":"hisn-journal-info/v1","first_wseq","last_wseq",
    /// "files","bytes"}` for the workspace and exit (0.6.3). Always JSON.
    #[arg(
        long,
        conflicts_with_all = ["session", "seat", "kind", "since", "last", "after_wseq"]
    )]
    pub info: bool,
    /// Print the records unchanged as JSON (one per line).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Emit machine-readable JSON instead of the table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CapabilitiesArgs {
    /// Emit machine-readable JSON instead of the text table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Validate a policy file (default ./hisn.toml).
    Validate { file: Option<PathBuf> },
    /// Print the JSON Schema of hisn-policy/v1.
    Schema,
    /// Print the mount targets the policy will produce (JSON array); used by
    /// the leak tests to check `hisn inspect` against the plan.
    Plan { file: Option<PathBuf> },
}

/// `PATH[:ro|rw]` (the mode suffix is optional; default ro).
pub fn parse_grant_spec(spec: &str) -> Result<(String, crate::control::Mode), String> {
    use crate::control::Mode;
    let (path, mode) = match spec.rsplit_once(':') {
        Some((p, "ro")) => (p, Mode::Ro),
        Some((p, "rw")) => (p, Mode::Rw),
        _ => (spec, Mode::Ro),
    };
    if path.is_empty() {
        return Err(format!("empty path in grant {spec:?}"));
    }
    Ok((path.to_owned(), mode))
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List the profile search path and built-in profiles.
    List,
    /// Explain a profile's capabilities and risk labels (default: base).
    Explain { name: Option<String> },
    /// Validate a profile file (default: the built-in base).
    Validate {
        file: Option<PathBuf>,
        /// Emit the `hisn-profile-validation/v1` object instead of the
        /// resolved policy; text output is unchanged without this flag.
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Mode;
    use clap::Parser;

    #[test]
    fn grant_specs() {
        assert_eq!(parse_grant_spec("/a").unwrap(), ("/a".into(), Mode::Ro));
        assert_eq!(parse_grant_spec("/a:ro").unwrap(), ("/a".into(), Mode::Ro));
        assert_eq!(parse_grant_spec("/a:rw").unwrap(), ("/a".into(), Mode::Rw));
        // a colon that is not a mode suffix belongs to the path
        assert_eq!(parse_grant_spec("/a:b").unwrap(), ("/a:b".into(), Mode::Ro));
        assert!(parse_grant_spec(":rw").is_err());
    }

    #[test]
    fn run_command_parses_like_the_brief() {
        let c = Cli::try_parse_from([
            "hisn",
            "run",
            "--policy",
            "p.toml",
            "--cwd",
            "/w",
            "--session-id",
            "s1",
            "--network",
            "host",
            "--grant",
            "/x:rw",
            "--grant",
            "/y",
            "--",
            "ls",
            "-la",
        ])
        .unwrap();
        let Command::Run(r) = c.command else {
            panic!("not run")
        };
        assert_eq!(r.command, ["ls", "-la"]);
        assert_eq!(r.grants, ["/x:rw", "/y"]);
        assert_eq!(r.network, Some(NetworkArg::Host));
        assert!(
            Cli::try_parse_from(["hisn", "run"]).is_ok_and(|c| match c.command {
                Command::Run(r) => r.check_command().is_err(),
                _ => false,
            }),
            "a command (or --detach) is required"
        );
        assert!(Cli::try_parse_from(["hisn", "run", "--network", "bridge", "--", "ls"]).is_err());
    }

    #[test]
    fn protect_git_cli_flag_parses() {
        use crate::policy::ProtectGit;
        let run = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(r) => r,
            _ => panic!("not run"),
        };

        let r = run(&["hisn", "run", "--protect-git", "--", "git", "status"]);
        assert_eq!(r.protect_git, Some(ProtectGit::All));
        assert_eq!(r.command, ["git", "status"]);

        let r = run(&["hisn", "run", "--protect-git=hooks", "--", "true"]);
        assert_eq!(r.protect_git, Some(ProtectGit::Hooks));

        let r = run(&["hisn", "run", "--protect-git=all", "--", "true"]);
        assert_eq!(r.protect_git, Some(ProtectGit::All));

        let r = run(&["hisn", "run", "--protect-git=none", "--", "true"]);
        assert_eq!(r.protect_git, Some(ProtectGit::None));

        let r = run(&["hisn", "run", "--", "true"]);
        assert_eq!(r.protect_git, None);
    }

    #[test]
    fn limits_flags_parse_and_check_command_validates() {
        // Block 2: check_command validates grammar/bounds only;
        // application (and its E_LIMITS_UNAVAILABLE failure) is in
        // prepare/the launcher.
        let run = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(r) => r,
            _ => panic!("not run"),
        };
        let r = run(&["hisn", "run", "--memory", "512M", "--", "ls"]);
        assert_eq!(r.memory.as_deref(), Some("512M"));
        assert!(r.check_command().is_ok());

        let r = run(&["hisn", "run", "--cpus", "0.5", "--", "ls"]);
        assert_eq!(r.cpus, Some(0.5));
        assert!(r.check_command().is_ok());

        let r = run(&["hisn", "run", "--pids", "64", "--", "ls"]);
        assert_eq!(r.pids, Some(64));
        assert!(r.check_command().is_ok());

        // Invalid values fail with the same messages as the profile
        // side. `=` form: clap would otherwise take a leading `-`
        // as the next flag name (reviewer finding).
        let r = run(&["hisn", "run", "--memory=bogus", "--", "ls"]);
        let e = r.check_command().unwrap_err();
        assert!(e.starts_with("--memory:"), "{e}");
        let r = run(&["hisn", "run", "--cpus=-1", "--", "ls"]);
        let e = r.check_command().unwrap_err();
        assert!(e.starts_with("--cpus:"), "{e}");
        let r = run(&["hisn", "run", "--cpus=nan", "--", "ls"]);
        let e = r.check_command().unwrap_err();
        assert!(e.starts_with("--cpus:"), "{e}");
        let r = run(&["hisn", "run", "--pids=1", "--", "ls"]);
        let e = r.check_command().unwrap_err();
        assert!(e.starts_with("--pids:"), "{e}");

        // No limits flags: unchanged behaviour.
        let r = run(&["hisn", "run", "--", "ls"]);
        assert!(r.check_command().is_ok());
    }

    #[test]
    fn limits_start_timeout_parses_and_check_command_validates() {
        let run = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(r) => r,
            _ => panic!("not run"),
        };

        // `--limits-start-timeout 30` parses to 30, and 30 is the default.
        let r = run(&["hisn", "run", "--limits-start-timeout", "30", "--", "ls"]);
        assert_eq!(r.limits_start_timeout, 30);
        let r = run(&["hisn", "run", "--", "ls"]);
        assert_eq!(r.limits_start_timeout, 30);

        for secs in [0, 601] {
            let mut r = run(&["hisn", "run", "--", "ls"]);
            r.limits_start_timeout = secs;
            let e = r.check_command().unwrap_err();
            assert!(
                e.contains(&format!(
                    "invalid --limits-start-timeout {secs}: must be between 1 and 600 seconds"
                )),
                "{e}"
            );
        }
        for secs in [1, 30, 600] {
            let mut r = run(&["hisn", "run", "--", "ls"]);
            r.limits_start_timeout = secs;
            assert!(r.check_command().is_ok(), "{secs}");
        }
    }

    #[test]
    fn ready_fd_check_command_validates() {
        let run = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(r) => r,
            _ => panic!("not run"),
        };

        for fd in [0, 1, 2, -1] {
            let mut r = run(&["hisn", "run", "--", "ls"]);
            r.ready_fd = Some(fd);
            let e = r.check_command().unwrap_err();
            assert!(e.contains("invalid --ready-fd"), "{fd}: {e}");
        }

        // An open pipe descriptor >= 3 is accepted...
        let mut fds = [-1, -1];
        // SAFETY: `fds` points to two valid i32 slots for pipe(2) to fill.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "pipe failed");
        let (read_fd, write_fd) = (fds[0], fds[1]);
        assert!(read_fd >= 3 && write_fd >= 3, "fds: {fds:?}");
        let mut r = run(&["hisn", "run", "--", "ls"]);
        r.ready_fd = Some(write_fd);
        assert!(r.check_command().is_ok());

        // ...but once closed it is rejected, as is a never-open descriptor.
        // SAFETY: `write_fd` is an open descriptor owned by this test.
        unsafe { libc::close(write_fd) };
        // In multi-threaded `cargo test`, another thread may recycle the
        // just-closed fd; only assert rejection if it is still closed. The
        // never-open case below covers the rejection path deterministically.
        // SAFETY: fcntl F_GETFD queries the file descriptor table without side effects.
        if unsafe { libc::fcntl(write_fd, libc::F_GETFD) < 0 } {
            let e = r.check_command().unwrap_err();
            assert!(
                e.contains(&format!(
                    "invalid --ready-fd {write_fd}: not an open file descriptor"
                )),
                "{e}"
            );
        }
        let mut r = run(&["hisn", "run", "--", "ls"]);
        r.ready_fd = Some(1_000_000);
        assert!(r.check_command().unwrap_err().contains("not an open"));

        // SAFETY: `read_fd` is an open descriptor owned by this test.
        unsafe { libc::close(read_fd) };
    }

    #[test]
    fn detach_and_command_are_mutually_exclusive() {
        let run = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(r) => r,
            _ => panic!("not run"),
        };
        assert!(run(&["hisn", "run", "--detach"]).check_command().is_ok());
        assert!(run(&["hisn", "run", "--", "ls"]).check_command().is_ok());
        assert!(
            run(&["hisn", "run", "--detach", "--", "ls"])
                .check_command()
                .is_err()
        );
        assert!(run(&["hisn", "run"]).check_command().is_err());
    }

    #[test]
    fn exec_command_parses() {
        let c = Cli::try_parse_from([
            "hisn",
            "exec",
            "--session",
            "s1",
            "--cwd",
            "/w",
            "--env",
            "A=1",
            "--env",
            "B=x=y",
            "--tty",
            "--",
            "sh",
            "-c",
            "true",
        ])
        .unwrap();
        let Command::Exec(e) = c.command else {
            panic!("not exec")
        };
        assert_eq!(e.session, "s1");
        assert_eq!(e.cwd.as_deref(), Some(std::path::Path::new("/w")));
        assert_eq!(e.env, ["A=1", "B=x=y"]);
        assert!(e.tty);
        assert_eq!(e.command, ["sh", "-c", "true"]);
        assert!(
            Cli::try_parse_from(["hisn", "exec", "--session", "s"]).is_err(),
            "command required"
        );
        assert!(
            Cli::try_parse_from(["hisn", "exec", "--", "ls"]).is_err(),
            "session required"
        );
    }

    #[test]
    fn env_specs() {
        assert_eq!(parse_env_spec("A=1").unwrap(), ("A".into(), "1".into()));
        assert_eq!(parse_env_spec("A=").unwrap(), ("A".into(), "".into()));
        assert_eq!(parse_env_spec("A=b=c").unwrap(), ("A".into(), "b=c".into()));
        assert!(parse_env_spec("=x").is_err());
        assert!(parse_env_spec("nothing").is_err());
    }

    #[test]
    fn env_file_parses_lines_and_skips_comments() {
        // 0.4.1 step 6: KEY=VALUE lines; blank lines and '#' comments ignored;
        // a bad line names its number.
        let body = "# a comment\n\nGOFLAGS=-mod=mod\nTOKEN=secret\n  # indented comment\nX=a=b\n";
        let got = parse_env_file(body).unwrap();
        assert_eq!(
            got,
            vec![
                ("GOFLAGS".to_string(), "-mod=mod".to_string()),
                ("TOKEN".to_string(), "secret".to_string()),
                ("X".to_string(), "a=b".to_string()),
            ]
        );
        assert!(parse_env_file("").unwrap().is_empty());
        let e = parse_env_file("A=1\nnot-a-pair\n").unwrap_err();
        assert!(e.contains("line 2"), "{e}");
    }

    #[test]
    fn other_commands_parse() {
        for argv in [
            &["hisn", "grant", "--session", "s", "/p", "--rw"][..],
            &["hisn", "revoke", "--session", "s", "/p", "--hard"],
            &["hisn", "ls"],
            &["hisn", "ls", "--session", "s"],
            &["hisn", "inspect", "--session", "s"],
            &["hisn", "kill", "--session", "s", "--signal", "KILL"],
            &["hisn", "check", "--json"],
            &["hisn", "policy", "validate"],
            &["hisn", "policy", "schema"],
        ] {
            assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
        }
    }
}

#[cfg(test)]
mod json_flag_tests {
    use super::*;

    #[test]
    fn new_json_flags_parse_and_default_off() {
        let c = Cli::try_parse_from(["hisn", "run", "--detach", "--json"]).unwrap();
        match c.command {
            Command::Run(a) => assert!(a.json && a.detach),
            _ => panic!(),
        }
        // --json on run needs --detach (a foreground run owns stdout).
        assert!(Cli::try_parse_from(["hisn", "run", "--json", "--", "ls"]).is_err());
        let c = Cli::try_parse_from(["hisn", "stop", "--session", "s"]).unwrap();
        match c.command {
            Command::Stop(a) => assert!(!a.json),
            _ => panic!(),
        }
        assert!(Cli::try_parse_from(["hisn", "stop", "--session", "s", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["hisn", "seat", "--json", "ls"]).is_ok());
        assert!(Cli::try_parse_from(["hisn", "rootfs", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["hisn", "rootfs", "list"]).is_ok());
        // exec has no --json by decision (the exec/exit record is the source).
        assert!(Cli::try_parse_from(["hisn", "exec", "--json", "s", "--", "ls"]).is_err());
    }

    #[test]
    fn exec_output_cli_parses_offset_and_stream() {
        let c = Cli::try_parse_from([
            "hisn",
            "exec-output",
            "--session",
            "s",
            "--exec",
            "e-3",
            "--stream",
            "stderr",
            "--offset",
            "1048576",
            "--json",
        ])
        .unwrap();
        let Command::ExecOutput(a) = c.command else {
            panic!("not exec-output")
        };
        assert_eq!(a.stream, OutputStream::Stderr);
        assert_eq!((a.offset, a.exec.as_str(), a.json), (1048576, "e-3", true));
        assert_eq!(a.incarnation, None);
        let c = Cli::try_parse_from(["hisn", "exec-output", "--session", "s", "--exec", "e-1"])
            .unwrap();
        let Command::ExecOutput(a) = c.command else {
            panic!()
        };
        assert_eq!((a.stream, a.offset), (OutputStream::Stdout, 0));
        assert!(
            Cli::try_parse_from([
                "hisn",
                "exec-output",
                "--session",
                "s",
                "--exec",
                "e-1",
                "--stream",
                "x"
            ])
            .is_err()
        );
    }

    #[test]
    fn exec_signal_cli_accepts_only_the_four() {
        for n in ["TERM", "INT", "KILL", "HUP"] {
            let c = Cli::try_parse_from([
                "hisn",
                "exec-signal",
                "--session",
                "s",
                "--exec",
                "e-1",
                "--signal",
                n,
                "--incarnation",
                "20261122T101500Z-9f3a",
            ])
            .unwrap();
            let Command::ExecSignal(a) = c.command else {
                panic!()
            };
            assert_eq!(a.signal.as_str(), n);
            assert_eq!(a.incarnation.as_deref(), Some("20261122T101500Z-9f3a"));
        }
        for bad in ["USR1", "9", "term2"] {
            assert!(
                Cli::try_parse_from([
                    "hisn",
                    "exec-signal",
                    "--session",
                    "s",
                    "--exec",
                    "e-1",
                    "--signal",
                    bad
                ])
                .is_err(),
                "{bad}"
            );
        }
        assert!(
            Cli::try_parse_from(["hisn", "exec-signal", "--session", "s", "--exec", "e-1"])
                .is_err()
        );
    }

    #[test]
    fn exec_status_cli_parses() {
        let c = Cli::try_parse_from([
            "hisn",
            "exec-status",
            "--session",
            "s",
            "--exec",
            "e-9",
            "--json",
        ])
        .unwrap();
        let Command::ExecStatus(a) = c.command else {
            panic!()
        };
        assert!(a.json);
        assert_eq!(a.exec, "e-9");
    }
}
