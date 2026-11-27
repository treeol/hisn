//! Session limits (0.7.0, Block 1): parsing, validation and the
//! CLI-over-profile merge for the `[limits]` profile table and the
//! `run --memory/--cpus/--pids` flags.
//!
//! This module is pure (no filesystem, no syscalls): everything here
//! is unit-tested. Applying limits to cgroups is Block 2; OOM/pids
//! watchers are Block 3. The plan is `docs/plans/0.7.0-limits.md`
//! (§§4-5); where this module and the plan disagree, the code here
//! is updated to match the plan's normative grammar.

use serde::{Deserialize, Serialize};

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
}
