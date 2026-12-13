//! Per-user session name registry (0.4.0, step 1a).
//!
//! A session may carry a human name (`hisn run --name`). Names are unique per
//! user across every candidate runtime root. The authoritative mapping
//! name -> id lives in `names.json` inside the `/tmp/hisn-$UID` root, always,
//! regardless of which root the session itself is in. `names.lock` in the same
//! root serialises writers. Both go through `session::ensure_root`, so the
//! owner, symlink and mode checks apply.
//!
//! The index is a cache of truth that lives in the session directories: each
//! session's `name` file is the source for its name. If the index is missing
//! or unparseable, lookups fall back to scanning every candidate root's
//! `name` files, and `repair` rewrites the index from that scan.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::policy::is_valid_session_id;
use crate::rootfs_store::is_valid_name;
use crate::session::{SessionError, ensure_root};

pub const INDEX_FILE: &str = "names.json";
pub const LOCK_FILE: &str = "names.lock";
pub const NAME_FILE: &str = "name";

/// The fixed home of the registry: the `/tmp/hisn-$UID` root, for every user
/// regardless of `XDG_RUNTIME_DIR`.
pub fn registry_root(uid: u32) -> PathBuf {
    PathBuf::from(format!("/tmp/hisn-{uid}"))
}

#[derive(Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Index {
    /// Name -> session id.
    pub names: BTreeMap<String, String>,
}

/// Exclusive lock on `names.lock`, released on drop.
pub struct Lock {
    _file: File,
}

impl Lock {
    /// Take the registry lock. Blocks until available.
    pub fn take(reg_root: &Path, uid: u32) -> Result<Self, SessionError> {
        ensure_root(reg_root, uid)?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(reg_root.join(LOCK_FILE))?;
        // SAFETY: flock on a valid, owned fd; no memory is touched.
        let rc = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { _file: f })
    }
}

/// Read the index. A missing or unparseable file yields `None`, which tells
/// the caller to fall back to a scan.
pub fn read_index(reg_root: &Path) -> Option<Index> {
    let text = fs::read_to_string(reg_root.join(INDEX_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Atomically replace the index: write a temp file, fsync, rename.
pub fn write_index(reg_root: &Path, idx: &Index) -> io::Result<()> {
    let tmp = reg_root.join(format!(".{INDEX_FILE}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let body = serde_json::to_string(idx).map_err(io::Error::other)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, reg_root.join(INDEX_FILE))
}

/// Read a session's `name` file, if it has one and it is valid.
pub fn name_of(session_dir: &Path) -> Option<String> {
    let md = fs::symlink_metadata(session_dir.join(NAME_FILE)).ok()?;
    if !md.file_type().is_file() {
        return None;
    }
    let s = fs::read_to_string(session_dir.join(NAME_FILE)).ok()?;
    let s = s.trim_end_matches('\n').to_owned();
    is_valid_name(&s).then_some(s)
}

/// Scan every candidate root for session directories that carry a name.
/// Returns `(name, id)` pairs. Used only as the fallback path.
pub fn scan_names(roots: &[PathBuf]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for r in roots {
        let Ok(rd) = fs::read_dir(r) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Some(id) = e.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !p.is_dir() || !is_valid_session_id(&id) {
                continue;
            }
            if let Some(name) = name_of(&p) {
                out.push((name, id));
            }
        }
    }
    out.sort();
    out
}

/// Resolve a name to a session id. The index is authoritative; if it is
/// missing or unparseable, fall back to a scan. The index is not rewritten
/// here; `repair` does that.
pub fn resolve_name(reg_root: &Path, roots: &[PathBuf], name: &str) -> Option<String> {
    match read_index(reg_root) {
        Some(idx) => idx.names.get(name).cloned(),
        None => scan_names(roots)
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| id),
    }
}

/// Rebuild the index from the session directories. Caller holds the lock.
/// Returns the number of names recorded.
pub fn repair(reg_root: &Path, roots: &[PathBuf]) -> io::Result<usize> {
    let mut idx = Index::default();
    for (name, id) in scan_names(roots) {
        idx.names.entry(name).or_insert(id);
    }
    let n = idx.names.len();
    write_index(reg_root, &idx)?;
    Ok(n)
}

/// Reserve a name for a new session `id`. Caller holds the lock.
/// Refuses names that are invalid, that are already in use by a live
/// session in any root, or that equal another session's id.
pub fn reserve(
    reg_root: &Path,
    roots: &[PathBuf],
    name: &str,
    id: &str,
) -> Result<(), RegistryError> {
    if !is_valid_name(name) {
        return Err(RegistryError::BadName(name.into()));
    }
    if name == id {
        return Err(RegistryError::NameIsId(name.into()));
    }
    // A name may not equal an existing session id in any root.
    for r in roots {
        if r.join(name).exists() {
            return Err(RegistryError::NameIsId(name.into()));
        }
    }
    let mut idx = read_index(reg_root).unwrap_or_else(|| {
        // Index missing or broken: rebuild from disk before deciding.
        let mut i = Index::default();
        for (n, i2) in scan_names(roots) {
            i.names.entry(n).or_insert(i2);
        }
        i
    });
    // A name is taken while the index maps it. Stopped sessions now release
    // their name immediately via `release_session_name` while keeping their
    // `<session-id>` directory and `session.json.name` for
    // inspection/archiving/prefix-prune, so a stopped session's name is
    // reusable at once; crashed sessions still hold their name until pruned
    // or killed (which drops the entry via `ls --prune` repair). This
    // index-based check is also race-free across concurrent `run`s, which a
    // directory-existence check (the dir is published later) is not.
    if idx.names.contains_key(name) {
        return Err(RegistryError::Taken(name.into()));
    }
    idx.names.insert(name.into(), id.into());
    write_index(reg_root, &idx)?;
    Ok(())
}

/// Drop a name from the index, but only if it still maps to `id`. Caller
/// holds the lock. Missing names and a name that now maps to a different id
/// are no-ops: a late cleanup from an older session must never delete a newer
/// session's name mapping (0.4.1 step 6).
pub fn release(reg_root: &Path, name: &str, id: &str) -> io::Result<()> {
    let Some(mut idx) = read_index(reg_root) else {
        return Ok(());
    };
    if idx.names.get(name).map(String::as_str) == Some(id) {
        idx.names.remove(name);
        write_index(reg_root, &idx)?;
    }
    Ok(())
}

/// Release a session's active name reservation while keeping its directory:
/// unlink `<session_dir>/name` and drop the index entry, atomically under
/// the registry lock. The directory and `session.json` (including its
/// `name` field) stay for inspection/archiving/prefix-prune. Captures the
/// name before unlinking (`name` file first, then `session.json`), so
/// `repair` cannot resurrect it from the scan (which reads `name` files).
/// `release` only removes the name if it still maps to `id`, so this never
/// disturbs a newly reassigned session. Returns whether a name was held.
pub fn release_session_name(
    reg_root: &Path,
    session_dir: &Path,
    id: &str,
    uid: u32,
) -> io::Result<bool> {
    let _lock = Lock::take(reg_root, uid).map_err(|e| io::Error::other(e.to_string()))?;
    let name =
        name_of(session_dir).or_else(|| crate::sessionmeta::read(session_dir).and_then(|m| m.name));
    match fs::remove_file(session_dir.join(NAME_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(n) = &name {
        release(reg_root, n, id)?;
    }
    Ok(name.is_some())
}

/// Write `name` into a session directory, mode 0600.
pub fn write_name_file(session_dir: &Path, name: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(session_dir.join(NAME_FILE))?;
    writeln!(f, "{name}")
}

/// Owner uid of a path, for checks that do not go through `ensure_root`.
pub fn owner_of(p: &Path) -> io::Result<u32> {
    Ok(fs::symlink_metadata(p)?.uid())
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("invalid session name {0:?}: use letters, digits, '.', '_' or '-' (no leading '.')")]
    BadName(String),
    #[error("name {0:?} is already in use")]
    Taken(String),
    #[error("name {0:?} collides with a session id")]
    NameIsId(String),
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "hisn-reg-{label}-{}-{}",
            std::process::id(),
            crate::session::random_id().unwrap()
        ));
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        d
    }

    fn uid() -> u32 {
        rustix::process::getuid().as_raw()
    }

    fn mk_session(root: &Path, id: &str, name: Option<&str>) {
        let d = root.join(id);
        fs::create_dir_all(&d).unwrap();
        if let Some(n) = name {
            write_name_file(&d, n).unwrap();
        }
    }

    #[test]
    fn reserve_then_resolve_uses_index() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        let _ = uid();
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "alpha", "abc123").unwrap();
        }
        assert_eq!(
            resolve_name(&reg, &roots, "alpha").as_deref(),
            Some("abc123")
        );
    }

    #[test]
    fn duplicate_name_is_refused() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        let _l = Lock::take(&reg, uid()).unwrap();
        reserve(&reg, &roots, "alpha", "id1").unwrap();
        // 0.4.1 step 6: a name is taken while its session dir exists.
        mk_session(&r1, "id1", Some("alpha"));
        assert!(matches!(
            reserve(&reg, &roots, "alpha", "id2"),
            Err(RegistryError::Taken(_))
        ));
    }

    fn mk_named_session(root: &Path, id: &str, name: &str) -> PathBuf {
        let dir = root.join(id);
        fs::create_dir_all(&dir).unwrap();
        write_name_file(&dir, name).unwrap();
        let meta = crate::sessionmeta::SessionMeta::new(
            id,
            Some(name),
            crate::sessionmeta::Owner {
                uid: uid(),
                label: "local".into(),
                client_id: "test".into(),
                extra: std::collections::BTreeMap::new(),
            },
            "/w",
            "host",
        );
        meta.write_to(&dir).unwrap();
        dir
    }

    #[test]
    fn name_is_reusable_after_prune_repairs_the_index() {
        // 0.4.1 step 6: a stopped session keeps its dir (and its name). `ls
        // --prune` removes the dir and repairs the index (drops the entry);
        // only then is the name free. `reserve` itself keeps the index entry
        // while the dir exists. (Stopped sessions now also release their
        // name immediately via `release_session_name`, keeping the dir; a
        // crashed session still holds its name until this prune path.)
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "seat", "oldid").unwrap();
        }
        mk_session(&r1, "oldid", Some("seat"));
        // Still taken while the dir exists.
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            assert!(matches!(
                reserve(&reg, &roots, "seat", "newid"),
                Err(RegistryError::Taken(_))
            ));
        }
        // Prune removes the dir; repair drops the stale index entry.
        fs::remove_dir_all(r1.join("oldid")).unwrap();
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            repair(&reg, &roots).unwrap();
            reserve(&reg, &roots, "seat", "newid").unwrap();
        }
        assert_eq!(resolve_name(&reg, &roots, "seat").as_deref(), Some("newid"));
    }

    #[test]
    fn release_session_name_frees_name_and_repair_does_not_resurrect_it() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        // Real `run` order: reserve first, then publish the dir carrying
        // the name file (a name file already on disk would be rebuilt
        // into the index by `reserve`'s scan fallback).
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "work", "id1").unwrap();
        }
        let dir1 = mk_named_session(&r1, "id1", "work");
        assert!(release_session_name(&reg, &dir1, "id1", uid()).unwrap());
        assert!(!dir1.join(NAME_FILE).exists(), "name file removed");
        assert!(dir1.exists(), "session dir kept");
        assert_eq!(
            crate::sessionmeta::read(&dir1).unwrap().name.as_deref(),
            Some("work"),
            "session.json.name kept for inspection"
        );
        assert!(
            !read_index(&reg).unwrap().names.contains_key("work"),
            "names.json no longer has work"
        );
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            repair(&reg, &roots).unwrap();
            assert!(
                !read_index(&reg).unwrap().names.contains_key("work"),
                "repair must not resurrect work"
            );
            reserve(&reg, &roots, "work", "id2").unwrap();
        }
        assert_eq!(resolve_name(&reg, &roots, "work").as_deref(), Some("id2"));
        assert!(dir1.exists());
        assert_eq!(
            crate::sessionmeta::read(&dir1).unwrap().name.as_deref(),
            Some("work")
        );
    }

    #[test]
    fn release_session_name_is_idempotent_and_does_not_disturb_reassigned_name() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        // Reserve before publishing the dir, as in `run` (see above).
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "work", "id1").unwrap();
        }
        let dir1 = mk_named_session(&r1, "id1", "work");
        assert!(release_session_name(&reg, &dir1, "id1", uid()).unwrap());
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "work", "id2").unwrap();
        }
        // Second call on the old dir: name file is already gone, but
        // session.json still names "work"; release() must not disturb id2.
        let _ = release_session_name(&reg, &dir1, "id1", uid()).unwrap();
        assert_eq!(
            read_index(&reg)
                .unwrap()
                .names
                .get("work")
                .map(String::as_str),
            Some("id2")
        );
        let _ = release_session_name(&reg, &dir1, "id1", uid()).unwrap();
        assert_eq!(
            read_index(&reg)
                .unwrap()
                .names
                .get("work")
                .map(String::as_str),
            Some("id2")
        );
    }

    #[test]
    fn invalid_and_id_colliding_names_are_refused() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        let _l = Lock::take(&reg, uid()).unwrap();
        assert!(matches!(
            reserve(&reg, &roots, ".hidden", "id1"),
            Err(RegistryError::BadName(_))
        ));
        mk_session(&r1, "existingid", None);
        assert!(matches!(
            reserve(&reg, &roots, "existingid", "id2"),
            Err(RegistryError::NameIsId(_))
        ));
        assert!(matches!(
            reserve(&reg, &roots, "same", "same"),
            Err(RegistryError::NameIsId(_))
        ));
    }

    #[test]
    fn index_missing_falls_back_to_scan() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        mk_session(&r1, "id9", Some("beta"));
        let roots = vec![r1];
        assert!(read_index(&reg).is_none());
        assert_eq!(resolve_name(&reg, &roots, "beta").as_deref(), Some("id9"));
    }

    #[test]
    fn index_unparseable_falls_back_to_scan() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        mk_session(&r1, "id7", Some("gamma"));
        fs::write(reg.join(INDEX_FILE), "{not json").unwrap();
        let roots = vec![r1];
        assert!(read_index(&reg).is_none());
        assert_eq!(resolve_name(&reg, &roots, "gamma").as_deref(), Some("id7"));
    }

    #[test]
    fn repair_rebuilds_index_from_scan() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        mk_session(&r1, "id1", Some("one"));
        mk_session(&r1, "id2", None);
        let roots = vec![r1];
        let n = repair(&reg, &roots).unwrap();
        assert_eq!(n, 1);
        let idx = read_index(&reg).unwrap();
        assert_eq!(idx.names.get("one").map(String::as_str), Some("id1"));
    }

    #[test]
    fn release_drops_name_only_when_it_still_maps_to_the_id() {
        let reg = tmp("reg");
        let roots = vec![tmp("r1")];
        let _l = Lock::take(&reg, uid()).unwrap();
        reserve(&reg, &roots, "gone", "idx").unwrap();
        // A release naming a different id must be a no-op.
        release(&reg, "gone", "other").unwrap();
        assert!(read_index(&reg).unwrap().names.contains_key("gone"));
        // The matching release drops it.
        release(&reg, "gone", "idx").unwrap();
        assert!(!read_index(&reg).unwrap().names.contains_key("gone"));
        // A missing name is a no-op.
        release(&reg, "absent", "idx").unwrap();
    }

    /// Two runtime roots (two XDG_RUNTIME_DIR values) must share one index,
    /// so a name cannot be taken twice by sessions in different roots. The
    /// shared fallback root (`/tmp/hisn-$UID`) is visible to both.
    #[test]
    fn names_race_across_roots() {
        let reg = tmp("reg");
        let xdg_a = tmp("xdgA");
        let xdg_b = tmp("xdgB");
        let fb = tmp("fallback");
        let roots_a = vec![xdg_a.join("hisn"), fb.clone()];
        let roots_b = vec![xdg_b.join("hisn"), fb.clone()];
        // The real `run` order: reserve the name, then publish the dir. The
        // session lives in the shared fallback root.
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots_a, "shared", "ida").unwrap();
        }
        mk_session(&fb, "ida", Some("shared"));
        // The second root sees the same dir, so the same name is refused.
        let _l = Lock::take(&reg, uid()).unwrap();
        assert!(matches!(
            reserve(&reg, &roots_b, "shared", "idb"),
            Err(RegistryError::Taken(_))
        ));
        assert_eq!(
            resolve_name(&reg, &roots_b, "shared").as_deref(),
            Some("ida")
        );
    }

    /// Crash injection between reservation and session publication: a name
    /// reserved in the index with no session directory must not block a
    /// repair, and repair must drop it.
    #[test]
    fn crash_after_reserve_is_repaired_by_scan() {
        let reg = tmp("reg");
        let r1 = tmp("r1");
        let roots = vec![r1.clone()];
        {
            let _l = Lock::take(&reg, uid()).unwrap();
            reserve(&reg, &roots, "orphan", "neverpublished").unwrap();
        }
        // Simulated crash: no session dir was published.
        let _l = Lock::take(&reg, uid()).unwrap();
        let n = repair(&reg, &roots).unwrap();
        assert_eq!(n, 0);
        assert!(!read_index(&reg).unwrap().names.contains_key("orphan"));
    }
}
