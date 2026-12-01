//! ROCm GPU passthrough (0.7.1, ADR 0025).
//!
//! The `[gpu]` profile section and the `--gpu` / `--gpu-node` CLI
//! flags. A GPU request is **fail-closed**: if any device or
//! permission check fails, the session does not start (exit 125,
//! error code [`E_GPU_UNAVAILABLE`] naming the failed step).
//! Never starts silently without the GPU.
//!
//! Only `/dev/kfd` and `/dev/dri/renderD*` render nodes are ever
//! exposed — never `/dev/dri/card*`, never the whole `/dev/dri`,
//! never other devices. No new capabilities, no setuid, no change
//! to `no_new_privs` (ADR 0025).

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;

/// Fail-closed error code for every GPU device/permission failure.
pub const E_GPU_UNAVAILABLE: &str = "E_GPU_UNAVAILABLE";

/// The only vendor accepted in 0.7.1.
pub const VENDOR_ROCM: &str = "rocm";

/// The `[gpu]` profile section (ADR 0025). All keys optional;
/// `enabled` defaults to false, `vendor` defaults to `rocm`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GpuConfig {
    /// `enabled`: expose the GPU devices. Default false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// `vendor`: only `"rocm"` is accepted in 0.7.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// `render_nodes`: explicit render node names, each
    /// `^renderD[0-9]+$`. `None` (or empty) means "all renderD*
    /// present on the host".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render_nodes: Option<Vec<String>>,
}

/// The effective GPU request after merging profile + CLI. This is
/// what the supervisor checks and the mount plan binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuRequest {
    /// Always `rocm` in 0.7.1 (validated).
    pub vendor: String,
    /// Explicit nodes, or `None` = enumerate all renderD*.
    pub render_nodes: Option<Vec<String>>,
}

impl GpuRequest {
    /// The effective GPU request for `profile` + CLI overrides,
    /// or `None` when GPU is off. CLI wins over the profile
    /// (same precedence as `[limits]`).
    pub fn effective<'a>(
        profile: Option<&'a GpuConfig>,
        cli_gpu: bool,
        cli_nodes: &'a [String],
    ) -> Result<Option<GpuRequest>> {
        let from_profile = profile.cloned().unwrap_or_default();
        // `--gpu-node` alone implies `--gpu` (same as `--gpu`).
        let enabled = cli_gpu || from_profile.enabled || !cli_nodes.is_empty();
        // Validation runs even when disabled so that
        // `vendor = "nvidia"` is never silently ignored.
        // CLI nodes are validated here too (not only in
        // check_command): the merge must be self-enforcing, so a
        // `--args-json` path that skips check_command cannot
        // smuggle a path component into a device bind.
        if let Some(first) = validate_gpu_config(&from_profile).into_iter().next() {
            bail!("{first}");
        }
        if let Some(first) = validate_cli_gpu_nodes(cli_nodes).into_iter().next() {
            bail!("{first}");
        }
        if !enabled {
            return Ok(None);
        }
        let vendor = from_profile
            .vendor
            .clone()
            .unwrap_or_else(|| VENDOR_ROCM.to_string());
        if vendor != VENDOR_ROCM {
            bail!("gpu.vendor: {vendor:?} is not supported (only \"rocm\" is accepted in 0.7.1)");
        }
        let render_nodes = if !cli_nodes.is_empty() {
            Some(dedupe(cli_nodes))
        } else {
            from_profile.render_nodes.clone().map(|v| dedupe(&v))
        };
        Ok(Some(GpuRequest {
            vendor,
            render_nodes,
        }))
    }
}

/// Deduplicate while preserving first occurrence order.
fn dedupe(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in v {
        if !out.contains(n) {
            out.push(n.clone());
        }
    }
    out
}

/// A sandbox `/dev` device name as bound by the GPU passthrough:
/// `kfd` or `dri/renderD<digits>`.
pub fn is_gpu_device_name(name: &str) -> bool {
    name == "kfd" || name.strip_prefix("dri/").is_some_and(is_valid_render_node)
}

/// A render node name must be exactly `renderD` + digits, so no
/// path component can be smuggled into a device bind.
pub fn is_valid_render_node(name: &str) -> bool {
    let rest = match name.strip_prefix("renderD") {
        Some(r) if !r.is_empty() => r,
        _ => return false,
    };
    rest.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a `[gpu]` profile section. Returns error strings in
/// the same style as `surface_errors_into` / `validate_limits_config`.
/// Empty `render_nodes = []` means "all renderD* present" (same as
/// absent), so it is not an error — but every named entry must be
/// a bare `renderD<digits>` name.
pub fn validate_gpu_config(cfg: &GpuConfig) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some(v) = &cfg.vendor
        && v != VENDOR_ROCM
    {
        errors.push(format!(
            "gpu.vendor: {v:?} is not supported (only \"rocm\" is accepted in 0.7.1)"
        ));
    }
    if let Some(nodes) = &cfg.render_nodes {
        for n in nodes {
            if !is_valid_render_node(n) {
                errors.push(format!(
                    "gpu.render_nodes: {n:?} is not a valid render node name (expected renderD<digits>, e.g. \"renderD128\")"
                ));
            }
        }
    }
    errors
}

/// Validate `--gpu-node` values (CLI side). Same grammar as the
/// profile's `render_nodes`.
pub fn validate_cli_gpu_nodes(nodes: &[String]) -> Vec<String> {
    nodes
        .iter()
        .filter(|n| !is_valid_render_node(n))
        .map(|n| {
            format!(
                "--gpu-node: {n:?} is not a valid render node name (expected renderD<digits>, e.g. \"renderD128\")"
            )
        })
        .collect()
}

/// The device list to bind into the sandbox `/dev`, bare names
/// (`kfd`, `dri/renderD128`) — exactly what `mounts::plan` binds.
/// Empty when GPU is off.
pub fn device_list(req: Option<&GpuRequest>, present: &[String]) -> Vec<String> {
    match req {
        None => Vec::new(),
        Some(_) => {
            let mut v = vec!["kfd".to_string()];
            v.extend(present.iter().map(|n| format!("dri/{n}")));
            v
        }
    }
}

/// Split host-side checks (the order is part of the contract —
/// errors name the failed step): existence + char-device type
/// first (steps `*-exists`), then read-write accessibility
/// (steps `*-access`). `access(2)` checks the real uid/gid,
/// never group names — the host supplementary groups apply,
/// whatever the sandbox shows.
fn check_exists(step: &str, path: &std::path::Path) -> Result<()> {
    let md =
        std::fs::symlink_metadata(path).map_err(|e| anyhow!("{step} {}: {e}", path.display()))?;
    if !md.file_type().is_char_device() {
        bail!("{step} {}: not a character device", path.display());
    }
    Ok(())
}

fn check_access(step: &str, path: &std::path::Path) -> Result<()> {
    // SAFETY: access(2) on a NUL-free C string.
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("{step} {}: path contains NUL", path.display()))?;
    let rc = unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) };
    if rc != 0 {
        bail!(
            "{step} {}: not accessible read-write by the calling user: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Resolve the effective render node list for a request against
/// the host: explicit names verbatim (each must exist — a named
/// node that is absent is an error, never silently dropped),
/// otherwise all renderD* present. Pure over `dri` for tests.
pub fn resolve_render_nodes(req: &GpuRequest, dri: &std::path::Path) -> Result<Vec<String>> {
    match &req.render_nodes {
        Some(nodes) if !nodes.is_empty() => Ok(nodes.clone()),
        _ => {
            let all = enumerate_render_nodes(dri);
            if all.is_empty() {
                bail!(
                    "enumerate render nodes {}: no renderD* devices present",
                    dri.display()
                );
            }
            Ok(all)
        }
    }
}

/// The host-side GPU checks, in order (ADR 0025), over the real
/// `/dev`. Returns the bare device names to bind (`kfd`,
/// `dri/renderD…`). The caller wraps errors with
/// [`E_GPU_UNAVAILABLE`].
pub fn check_gpu_devices(req: &GpuRequest) -> Result<Vec<String>> {
    check_gpu_devices_at(req, std::path::Path::new("/dev"))
}

/// [`check_gpu_devices`] over an explicit `/dev` root (tests).
pub fn check_gpu_devices_at(req: &GpuRequest, dev: &std::path::Path) -> Result<Vec<String>> {
    // Order (ADR 0025): (1) kfd exists+char, (2) nodes
    // exist+char, (3) each rw-accessible. Existence wins over
    // access: a kfd permission failure reports `kfd-access`
    // only after every node is known to exist.
    let kfd = dev.join("kfd");
    check_exists("kfd-exists", &kfd)?;
    let nodes = resolve_render_nodes(req, &dev.join("dri"))?;
    for n in &nodes {
        check_exists("render-node-exists", &dev.join("dri").join(n))?;
    }
    check_access("kfd-access", &kfd)?;
    for n in &nodes {
        check_access("render-node-access", &dev.join("dri").join(n))?;
    }
    Ok(device_list(Some(req), &nodes))
}

/// The persisted form of `gpu.json` in the session dir (same
/// pattern as `limits.json`): vendor + exposed node names.
/// Read by `hisn ls --json` (`gpu` field, null when GPU is off).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuFile {
    pub vendor: String,
    pub nodes: Vec<String>,
}

/// Write `<session-dir>/gpu.json` atomically (tmp + rename, 0600).
pub fn write_gpu_file(session_dir: &std::path::Path, file: &GpuFile) -> std::io::Result<()> {
    let tmp = session_dir.join("gpu.json.tmp");
    std::fs::write(&tmp, serde_json::to_string(file).unwrap())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, session_dir.join("gpu.json"))
}

/// Read `gpu.json`, or `None` when absent/unparseable.
pub fn read_gpu_file(session_dir: &std::path::Path) -> Option<GpuFile> {
    let body = std::fs::read_to_string(session_dir.join("gpu.json")).ok()?;
    serde_json::from_str(&body).ok()
}

/// Enumerate the host's render nodes (`/dev/dri/renderD*`,
/// numeric order). Pure over the given `/dev/dri` path so tests
/// use a temp dir. Returns bare names (`renderD128`), never paths.
pub fn enumerate_render_nodes(dri: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(dri) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| is_valid_render_node(n))
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort_by_key(|n| {
        n.strip_prefix("renderD")
            .and_then(|d| d.parse::<u64>().ok())
    });
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(enabled: bool, vendor: Option<&str>, nodes: Option<Vec<&str>>) -> GpuConfig {
        GpuConfig {
            enabled,
            vendor: vendor.map(str::to_string),
            render_nodes: nodes.map(|v| v.into_iter().map(str::to_string).collect()),
        }
    }

    #[test]
    fn parse_defaults() {
        // Empty table: disabled, vendor unset, nodes unset.
        let c: GpuConfig = toml::from_str("").unwrap();
        assert!(!c.enabled);
        assert_eq!(c.vendor, None);
        assert_eq!(c.render_nodes, None);
    }

    #[test]
    fn parse_values() {
        let c: GpuConfig =
            toml::from_str("enabled = true\nvendor = \"rocm\"\nrender_nodes = [\"renderD128\"]")
                .unwrap();
        assert!(c.enabled);
        assert_eq!(c.vendor.as_deref(), Some("rocm"));
        assert_eq!(
            c.render_nodes.as_deref(),
            Some(["renderD128".to_string()].as_slice())
        );
    }

    #[test]
    fn vendor_nvidia_is_a_validation_error_naming_rocm() {
        let errors = validate_gpu_config(&cfg(true, Some("nvidia"), None));
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("rocm"), "{}", errors[0]);
    }

    #[test]
    fn gpu_device_name_grammar() {
        assert!(is_gpu_device_name("kfd"));
        assert!(is_gpu_device_name("dri/renderD128"));
        for bad in [
            "dri/card0",
            "../kfd",
            "kfd2",
            "dri/",
            "dri/renderD",
            "dri/renderDx",
        ] {
            assert!(!is_gpu_device_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn render_node_grammar() {
        assert!(is_valid_render_node("renderD128"));
        assert!(is_valid_render_node("renderD0"));
        assert!(is_valid_render_node("renderD99999"));
        for bad in [
            "../kfd",
            "card0",
            "renderD",
            "renderDx",
            "renderD128x",
            "/dev/dri/renderD128",
            "renderD 128",
            "",
            "renderd128",
            "renderD-1",
        ] {
            assert!(!is_valid_render_node(bad), "{bad:?}");
        }
    }

    #[test]
    fn validate_rejects_bad_names_and_accepts_empty_list() {
        let errors = validate_gpu_config(&cfg(
            true,
            None,
            Some(vec!["renderD128", "../kfd", "card0"]),
        ));
        assert_eq!(errors.len(), 2, "{errors:?}");
        // Empty list = all renderD* present: valid, and merge
        // treats it like absent (falls through to enumeration).
        assert!(validate_gpu_config(&cfg(true, None, Some(vec![]))).is_empty());
        let req = GpuRequest::effective(Some(&cfg(true, None, Some(vec![]))), false, &[])
            .unwrap()
            .unwrap();
        assert_eq!(req.render_nodes, Some(vec![]));
    }

    #[test]
    fn merge_cli_wins() {
        let profile = cfg(true, None, Some(vec!["renderD129"]));
        // CLI nodes win over profile nodes.
        let req = GpuRequest::effective(Some(&profile), false, &["renderD128".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(req.render_nodes, Some(vec!["renderD128".to_string()]));
        assert_eq!(req.vendor, "rocm");
        // CLI --gpu alone enables with all nodes.
        let req = GpuRequest::effective(None, true, &[]).unwrap().unwrap();
        assert_eq!(req.render_nodes, None);
        // Disabled everywhere → None.
        assert!(GpuRequest::effective(None, false, &[]).unwrap().is_none());
        assert!(
            GpuRequest::effective(Some(&cfg(false, None, None)), false, &[])
                .unwrap()
                .is_none()
        );
        // CLI node without --gpu still implies enabled.
        let req = GpuRequest::effective(None, false, &["renderD128".to_string()])
            .unwrap()
            .unwrap();
        assert_eq!(req.vendor, "rocm");
    }

    #[test]
    fn merge_rejects_nvidia_even_when_disabled() {
        // A present table with a bad vendor is an error even if
        // GPU is off: never silently ignore it.
        let errors = validate_gpu_config(&cfg(false, Some("nvidia"), None));
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn enumerate_finds_only_render_nodes_sorted() {
        let d = tempfile::tempdir().unwrap();
        for n in [
            "renderD129",
            "card0",
            "renderD128",
            "renderDx",
            "controlD64",
            "renderD",
        ] {
            std::fs::write(d.path().join(n), b"").unwrap();
        }
        assert_eq!(
            enumerate_render_nodes(d.path()),
            vec!["renderD128".to_string(), "renderD129".to_string()]
        );
        // Missing dir → empty, never an error.
        assert!(enumerate_render_nodes(&d.path().join("nope")).is_empty());
    }

    #[test]
    fn cli_node_validation() {
        assert!(validate_cli_gpu_nodes(&["renderD128".to_string()]).is_empty());
        let errors = validate_cli_gpu_nodes(&["../kfd".to_string(), "card0".to_string()]);
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn effective_validates_cli_nodes_and_dedupes() {
        // Defence in depth: effective() validates cli_nodes, so
        // a path component can never reach a device bind.
        let e = GpuRequest::effective(None, false, &["../kvm".to_string()]).unwrap_err();
        assert!(e.to_string().contains("--gpu-node"), "{e}");
        // Duplicates collapse, first occurrence wins.
        let req = GpuRequest::effective(
            None,
            false,
            &["renderD128".to_string(), "renderD128".to_string()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(req.render_nodes, Some(vec!["renderD128".to_string()]));
    }

    #[cfg(unix)]
    /// Create a real char device at `path`; returns false when
    /// the host refuses mknod (seccomp / userns without
    /// devices) — the caller then skips the char-device tests.
    fn make_char_dev(path: &std::path::Path) -> bool {
        let r = unsafe {
            libc::mknod(
                std::ffi::CString::new(path.as_os_str().as_bytes())
                    .unwrap()
                    .as_ptr(),
                libc::S_IFCHR | 0o666,
                libc::makedev(226, 128),
            )
        };
        r == 0
    }

    #[cfg(unix)]
    fn fake_dev(has_kfd: bool, nodes: &[&str], kfd_mode: u32) -> Option<tempfile::TempDir> {
        let d = tempfile::tempdir().unwrap();
        if has_kfd {
            let kfd = d.path().join("kfd");
            if !make_char_dev(&kfd) {
                return None;
            }
            std::fs::set_permissions(&kfd, std::fs::Permissions::from_mode(kfd_mode)).unwrap();
        }
        let dri = d.path().join("dri");
        std::fs::create_dir(&dri).unwrap();
        for n in nodes {
            if !make_char_dev(&dri.join(n)) {
                return None;
            }
        }
        Some(d)
    }

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn check_order_missing_kfd_beats_missing_node() {
        // Step 1 (kfd-exists) fires before node checks.
        let req = GpuRequest {
            vendor: "rocm".into(),
            render_nodes: Some(vec!["renderD99999".into()]),
        };
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("dri")).unwrap();
        let e = check_gpu_devices_at(&req, d.path())
            .unwrap_err()
            .to_string();
        assert!(e.contains("kfd-exists"), "{e}");
    }

    #[test]
    fn check_order_missing_node_beats_kfd_access() {
        // Step 2 (render-node-exists) fires before step 3
        // (kfd-access): a kfd that is not rw-accessible must not
        // mask a missing node. Skips when mknod is unavailable.
        let req = GpuRequest {
            vendor: "rocm".into(),
            render_nodes: Some(vec!["renderD99999".into()]),
        };
        let Some(d) = fake_dev(true, &[], 0o000) else {
            eprintln!("SKIP check_order_missing_node_beats_kfd_access: mknod unavailable");
            return;
        };
        let e = check_gpu_devices_at(&req, d.path())
            .unwrap_err()
            .to_string();
        assert!(e.contains("render-node-exists"), "{e}");
    }

    #[test]
    fn check_order_kfd_access_fires_after_existence() {
        // All nodes exist; kfd not rw → kfd-access.
        let req = GpuRequest {
            vendor: "rocm".into(),
            render_nodes: Some(vec!["renderD128".into()]),
        };
        // As root, access(2) succeeds on mode 000 — skip.
        if rustix::process::getuid().as_raw() == 0 {
            return;
        }
        let Some(d) = fake_dev(true, &["renderD128"], 0o000) else {
            eprintln!("SKIP check_order_kfd_access_fires_after_existence: mknod unavailable");
            return;
        };
        let e = check_gpu_devices_at(&req, d.path())
            .unwrap_err()
            .to_string();
        assert!(e.contains("kfd-access"), "{e}");
    }

    #[test]
    fn check_ok_returns_device_list() {
        let req = GpuRequest {
            vendor: "rocm".into(),
            render_nodes: Some(vec!["renderD128".into()]),
        };
        let Some(d) = fake_dev(true, &["renderD128"], 0o666) else {
            eprintln!("SKIP check_ok_returns_device_list: mknod unavailable");
            return;
        };
        let devs = check_gpu_devices_at(&req, d.path()).unwrap();
        assert_eq!(devs, vec!["kfd".to_string(), "dri/renderD128".to_string()]);
    }

    #[test]
    fn check_named_absent_node_is_an_error() {
        let req = GpuRequest {
            vendor: "rocm".into(),
            render_nodes: Some(vec!["renderD99999".into()]),
        };
        let Some(d) = fake_dev(true, &["renderD128"], 0o666) else {
            eprintln!("SKIP check_named_absent_node_is_an_error: mknod unavailable");
            return;
        };
        let e = check_gpu_devices_at(&req, d.path())
            .unwrap_err()
            .to_string();
        assert!(e.contains("render-node-exists"), "{e}");
    }

    #[test]
    fn gpu_file_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let f = GpuFile {
            vendor: "rocm".into(),
            nodes: vec!["renderD128".into()],
        };
        write_gpu_file(d.path(), &f).unwrap();
        assert_eq!(read_gpu_file(d.path()), Some(f));
        assert!(read_gpu_file(&d.path().join("absent")).is_none());
    }
}
