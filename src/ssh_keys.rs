//! Flexible SSH key specifier parsing, safe `.pub` file loading, and
//! upstream `SSH_AGENTC_REQUEST_IDENTITIES` probing.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::Digest;

const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const MAX_MSG_SIZE: u32 = 256 * 1024;
const MAX_PUB_FILE_BYTES: u64 = 16 * 1024;
const MAX_AGENT_IDENTITIES: u32 = 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Parse a 4-byte big-endian length from a byte slice.
fn parse_u32(data: &[u8]) -> Option<(u32, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let val = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    Some((val, &data[4..]))
}

/// Parse a length-prefixed byte string (SSH wire format: 4-byte length + data).
fn parse_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = parse_u32(data)?;
    let len = len as usize;
    if rest.len() < len {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

/// Read a complete ssh-agent message: 4-byte big-endian length + payload.
/// Returns the payload bytes (not including the length prefix).
fn read_msg(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_MSG_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("agent message too large: {len}"),
        ));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    Ok(payload)
}

/// Write a complete ssh-agent message: 4-byte big-endian length + payload.
fn write_msg(w: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len() as u32;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

/// Standard base64 encoding (RFC 4648).
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() {
            data[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < data.len() {
            data[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3f) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < data.len() {
            result.push(CHARS[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
        if i + 2 < data.len() {
            result.push(CHARS[(triple & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

/// Compute the SHA-256 fingerprint of a public key blob:
/// `SHA256:<unpadded-base64(sha256(blob))>`.
fn ssh_fingerprint(blob: &[u8]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(blob);
    let hash = hasher.finalize();
    let b64 = base64_encode(&hash);
    format!("SHA256:{}", b64.trim_end_matches('='))
}

fn base64_value(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard RFC 4648 base64.
///
/// Rejects whitespace, invalid characters, invalid lengths (`len % 4 == 1`,
/// or unpadded input requiring padding when `!allow_unpadded`), padding not
/// at the end, and non-zero unused trailing bits. Error messages never echo
/// the input.
pub(crate) fn base64_decode(input: &str, allow_unpadded: bool) -> Result<Vec<u8>> {
    if input.bytes().any(|b| b.is_ascii_whitespace()) {
        bail!("invalid base64: whitespace is not allowed");
    }
    let bytes = input.as_bytes();
    let pad_len = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad_len > 2 {
        bail!("invalid base64: invalid padding");
    }
    let data_len = bytes.len() - pad_len;
    let data = &bytes[..data_len];
    if data.contains(&b'=') {
        bail!("invalid base64: padding is only allowed at the end");
    }
    if pad_len > 0 {
        if !bytes.len().is_multiple_of(4) {
            bail!("invalid base64: invalid length");
        }
    } else if bytes.len() % 4 == 1 {
        bail!("invalid base64: invalid length");
    } else if !allow_unpadded && !bytes.len().is_multiple_of(4) {
        bail!("invalid base64: unpadded input is not allowed");
    }
    let mut values = Vec::with_capacity(data_len);
    for &b in data {
        match base64_value(b) {
            Some(v) => values.push(v),
            None => bail!("invalid base64: invalid character"),
        }
    }
    let mut out = Vec::with_capacity(data_len * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for v in values {
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xff) as u8);
            if nbits > 0 {
                acc &= (1u32 << nbits) - 1;
            } else {
                acc = 0;
            }
        }
    }
    if nbits > 0 && acc != 0 {
        bail!("invalid base64: non-zero unused trailing bits");
    }
    Ok(out)
}

/// A parsed SSH key specifier: an OpenSSH `SHA256:` fingerprint and, when
/// the spec carried a public-key blob, the canonical `key::<type> <blob>`
/// signing key derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshKey {
    pub fingerprint: String,
    pub signing_key: Option<String>,
}

fn looks_like_private_key(s: &str) -> bool {
    s.contains("-----BEGIN") || s.contains("---- BEGIN") || s.contains("PuTTY-User-Key-File-")
}

fn is_valid_key_type(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Parse an inline SSH key specifier: a `SHA256:` fingerprint or an
/// OpenSSH public key line (`[key::]<key_type> <base64_blob> [comment]`).
///
/// Input that looks like a private key is rejected without echoing it.
pub fn parse_ssh_key_spec(spec: &str) -> Result<ParsedSshKey> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("ssh key spec is empty");
    }
    if trimmed.contains('\0') {
        bail!("ssh key spec contains invalid characters");
    }
    if looks_like_private_key(trimmed) {
        bail!(
            "ssh key spec looks like a private key; only public keys or SHA256 fingerprints are accepted"
        );
    }
    if trimmed.contains('\r') || trimmed.contains('\n') {
        bail!("ssh key spec contains invalid characters");
    }
    if let Some(b64) = trimmed.strip_prefix("SHA256:") {
        let bytes = base64_decode(b64, true)?;
        if bytes.len() != 32 {
            bail!("SHA256 fingerprint must decode to 32 bytes");
        }
        return Ok(ParsedSshKey {
            fingerprint: format!("SHA256:{}", base64_encode(&bytes).trim_end_matches('=')),
            signing_key: None,
        });
    }
    let line = trimmed.strip_prefix("key::").unwrap_or(trimmed);
    let mut parts = line.split_ascii_whitespace();
    let key_type = parts.next();
    let b64_blob = parts.next();
    let (key_type, b64_blob) = match (key_type, b64_blob) {
        (Some(k), Some(b)) => (k, b),
        _ => bail!("ssh key spec must be a SHA256 fingerprint or an OpenSSH public key line"),
    };
    if !is_valid_key_type(key_type) {
        bail!("invalid ssh key type");
    }
    let blob = base64_decode(b64_blob, false)?;
    let (wire_type, rest) = match parse_string(&blob) {
        Some(v) => v,
        None => bail!("invalid ssh public key blob"),
    };
    if wire_type != key_type.as_bytes() || rest.is_empty() {
        bail!("ssh public key blob does not match its key type");
    }
    Ok(ParsedSshKey {
        fingerprint: ssh_fingerprint(&blob),
        signing_key: Some(format!("key::{key_type} {}", base64_encode(&blob))),
    })
}

/// Resolve an SSH key specifier, loading it from a `.pub` file when the
/// spec names a path.
///
/// A spec beginning `/`, `./`, `../`, or `~/`, or a whitespace-free spec
/// ending in `.pub` (or naming an existing path), is read as a file: at
/// most one non-comment line is accepted, regular files only, bounded by
/// `MAX_PUB_FILE_BYTES`. Anything else is parsed inline by
/// [`parse_ssh_key_spec`]. Errors name only the path, never file content.
pub fn resolve_ssh_key_spec(spec: &str) -> Result<ParsedSshKey> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("ssh key spec is empty");
    }
    if trimmed.contains('\0') {
        bail!("ssh key spec contains invalid characters");
    }
    if looks_like_private_key(trimmed) {
        bail!(
            "ssh key spec looks like a private key; only public keys or SHA256 fingerprints are accepted"
        );
    }
    let is_file_path = trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
        || (!trimmed.starts_with("SHA256:")
            && !trimmed.starts_with("key::")
            && !trimmed.contains(char::is_whitespace)
            && (trimmed.ends_with(".pub") || Path::new(trimmed).exists()));
    if !is_file_path {
        return parse_ssh_key_spec(trimmed);
    }
    let path: PathBuf = if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| anyhow::anyhow!("ssh key file path uses ~/ but HOME is not set"))?;
        PathBuf::from(home).join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("cannot open ssh key file {}", path.display()))?;
    if !file.metadata()?.file_type().is_file() {
        bail!("ssh key file {} is not a regular file", path.display());
    }
    let mut buf = Vec::new();
    file.take(MAX_PUB_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("cannot read ssh key file {}", path.display()))?;
    if buf.len() as u64 > MAX_PUB_FILE_BYTES {
        bail!("ssh key file {} is too large", path.display());
    }
    let content = match String::from_utf8(buf) {
        Ok(c) => c,
        Err(_) => bail!("ssh key file {} is not valid UTF-8", path.display()),
    };
    if looks_like_private_key(&content) {
        bail!("ssh key file {} looks like a private key", path.display());
    }
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        bail!("ssh key file {} contains no key", path.display());
    }
    if lines.len() > 1 {
        bail!(
            "ssh key file {} contains multiple keys; expected exactly one",
            path.display()
        );
    }
    parse_ssh_key_spec(lines[0])
}

/// One identity enumerated from the host SSH agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub fingerprint: String,
    pub key_type: String,
    pub base64_blob: String,
}

impl AgentIdentity {
    /// The canonical `key::<type> <base64_blob>` signing key for this identity.
    pub fn signing_key(&self) -> String {
        format!("key::{} {}", self.key_type, self.base64_blob)
    }
}

/// Probe the host agent at `host_auth_sock` with
/// `SSH_AGENTC_REQUEST_IDENTITIES` and enumerate its identities.
///
/// Bounded by `PROBE_TIMEOUT` overall and `MAX_AGENT_IDENTITIES` keys;
/// a malformed answer, a non-identities reply, or trailing bytes are errors.
pub fn list_host_identities(host_auth_sock: &str) -> Result<Vec<AgentIdentity>> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut stream = UnixStream::connect(host_auth_sock)
        .with_context(|| format!("cannot connect to ssh agent at {host_auth_sock}"))?;
    stream
        .set_read_timeout(Some(PROBE_TIMEOUT))
        .with_context(|| format!("cannot set read timeout on ssh agent at {host_auth_sock}"))?;
    stream
        .set_write_timeout(Some(PROBE_TIMEOUT))
        .with_context(|| format!("cannot set write timeout on ssh agent at {host_auth_sock}"))?;
    write_msg(&mut stream, &[SSH_AGENTC_REQUEST_IDENTITIES])
        .with_context(|| format!("cannot write to ssh agent at {host_auth_sock}"))?;
    let remaining = match deadline.checked_duration_since(Instant::now()) {
        Some(d) if !d.is_zero() => d,
        _ => bail!("ssh agent probe timed out"),
    };
    stream
        .set_read_timeout(Some(remaining))
        .with_context(|| format!("cannot set read timeout on ssh agent at {host_auth_sock}"))?;
    let response = read_msg(&mut stream)
        .with_context(|| format!("cannot read from ssh agent at {host_auth_sock}"))?;
    if response.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        bail!("ssh agent did not return an identities answer");
    }
    let (num_keys, mut rest) = match parse_u32(&response[1..]) {
        Some(v) => v,
        None => bail!("malformed ssh agent identities answer"),
    };
    if num_keys > MAX_AGENT_IDENTITIES {
        bail!("ssh agent returned too many identities");
    }
    let mut identities = Vec::new();
    for _ in 0..num_keys {
        let (blob, r1) = match parse_string(rest) {
            Some(v) => v,
            None => bail!("malformed ssh agent identities answer"),
        };
        let (_comment, r2) = match parse_string(r1) {
            Some(v) => v,
            None => bail!("malformed ssh agent identities answer"),
        };
        rest = r2;
        let (wire_type, wire_rest) = match parse_string(blob) {
            Some(v) => v,
            None => bail!("malformed ssh agent identity blob"),
        };
        if wire_rest.is_empty() {
            bail!("malformed ssh agent identity blob");
        }
        let wire_type_str = match std::str::from_utf8(wire_type) {
            Ok(s) => s,
            Err(_) => bail!("ssh agent identity key type is not valid UTF-8"),
        };
        if !is_valid_key_type(wire_type_str) {
            bail!("ssh agent identity has an invalid key type");
        }
        identities.push(AgentIdentity {
            fingerprint: ssh_fingerprint(blob),
            key_type: wire_type_str.to_owned(),
            base64_blob: base64_encode(blob),
        });
    }
    if !rest.is_empty() {
        bail!("ssh agent identities answer has trailing bytes");
    }
    Ok(identities)
}

/// Merge profile SSH config with CLI flags into an effective config.
///
/// Returns `Ok(None)` when SSH agent use is not enabled by any source.
/// Profile keys are parsed inline and CLI keys are resolved (allowing
/// `.pub` file paths); both are normalized to fingerprints and
/// deduplicated preserving declaration order (profile keys first).
pub fn merge_ssh_config(
    profile_ssh: Option<crate::profile::SshConfig>,
    cli_agent: bool,
    cli_keys: &[String],
    cli_git_sign: bool,
    cli_socket: Option<&str>,
) -> Result<Option<crate::profile::SshConfig>> {
    let prof = profile_ssh.unwrap_or_default();
    let agent = prof.agent || cli_agent || !cli_keys.is_empty() || cli_git_sign;
    if !agent {
        if cli_socket.is_some() {
            bail!(
                "--ssh-agent-socket requires --ssh-agent, --ssh-key, --git-sign, or [ssh] agent = true"
            );
        }
        return Ok(None);
    }
    let mut keys: Vec<String> = Vec::new();
    for key in &prof.keys {
        let parsed = parse_ssh_key_spec(key)?;
        if !keys.contains(&parsed.fingerprint) {
            keys.push(parsed.fingerprint);
        }
    }
    for key in cli_keys {
        let parsed = resolve_ssh_key_spec(key)?;
        if !keys.contains(&parsed.fingerprint) {
            keys.push(parsed.fingerprint);
        }
    }
    if let Some(sock) = cli_socket
        && !sock.starts_with('/')
    {
        bail!("--ssh-agent-socket must be an absolute path");
    }
    let git_sign = prof.git_sign || cli_git_sign;
    let socket = cli_socket.map(str::to_owned).or(prof.socket);
    Ok(Some(crate::profile::SshConfig {
        agent: true,
        keys,
        socket,
        git_sign,
    }))
}

/// Select the identity to use for Git signing from the host agent.
///
/// When `allowlist` is non-empty its first entry must be loaded in the
/// host agent. Otherwise the host agent must contain exactly one key,
/// which is auto-selected and used to narrow the allowlist.
pub fn select_git_signing_key(
    host_auth_sock: &str,
    allowlist: &[String],
) -> Result<(AgentIdentity, Vec<String>)> {
    let identities = list_host_identities(host_auth_sock)?;
    if let Some(first) = allowlist.first() {
        let selected = match identities.into_iter().find(|id| id.fingerprint == *first) {
            Some(selected) => selected,
            None => {
                bail!("ssh-agent: signing key {first} is not loaded in host agent {host_auth_sock}")
            }
        };
        return Ok((selected, allowlist.to_vec()));
    }
    match identities.len() {
        0 => bail!(
            "ssh-agent: --git-sign requires at least one key loaded in host agent {host_auth_sock} (load a key with ssh-add or pass --ssh-key)"
        ),
        1 => {
            let id = identities.into_iter().next().expect("checked len == 1");
            let narrowed = vec![id.fingerprint.clone()];
            Ok((id, narrowed))
        }
        n => bail!(
            "ssh-agent: host agent {host_auth_sock} has {n} keys loaded; pass --ssh-key <FP_OR_PUB_FILE> to select the signing key"
        ),
    }
}

/// Read a value from the host's global Git configuration, if present.
fn read_host_git_global(key: &str) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--global", "--get", key])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = std::str::from_utf8(&out.stdout).ok()?.trim();
    if !s.is_empty() && !s.contains(['\0', '\r', '\n']) {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Build default Git signing environment entries (`GIT_CONFIG_*` pairs).
///
/// When a signing identity is selected, SSH signing defaults are
/// emitted. Explicit CLI user name/email take precedence; otherwise,
/// when signing and the existing environment does not already set the
/// author/committer name or email, the host's global Git configuration
/// is consulted as a fallback.
pub fn build_git_sign_env_defaults(
    selected: Option<&AgentIdentity>,
    cli_user_name: Option<&str>,
    cli_user_email: Option<&str>,
    existing_env: &std::collections::BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut defaults = Vec::new();
    if let Some(id) = selected {
        defaults.push(("gpg.format".to_owned(), "ssh".to_owned()));
        defaults.push(("user.signingkey".to_owned(), id.signing_key()));
        defaults.push(("commit.gpgsign".to_owned(), "true".to_owned()));
        defaults.push(("tag.gpgsign".to_owned(), "true".to_owned()));
    }
    if let Some(n) = cli_user_name {
        defaults.push(("user.name".to_owned(), n.to_owned()));
    } else if selected.is_some()
        && !(existing_env.contains_key("GIT_AUTHOR_NAME")
            && existing_env.contains_key("GIT_COMMITTER_NAME"))
        && let Some(n) = read_host_git_global("user.name")
    {
        defaults.push(("user.name".to_owned(), n));
    }
    if let Some(e) = cli_user_email {
        defaults.push(("user.email".to_owned(), e.to_owned()));
    } else if selected.is_some()
        && !(existing_env.contains_key("GIT_AUTHOR_EMAIL")
            && existing_env.contains_key("GIT_COMMITTER_EMAIL"))
        && let Some(e) = read_host_git_global("user.email")
    {
        defaults.push(("user.email".to_owned(), e));
    }
    defaults
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn wire_string(data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(data);
        v
    }

    fn make_blob(key_type: &str, rest: &[u8]) -> Vec<u8> {
        let mut v = wire_string(key_type.as_bytes());
        v.extend_from_slice(&wire_string(rest));
        v
    }

    fn ed25519_blob() -> Vec<u8> {
        make_blob("ssh-ed25519", &[7u8; 32])
    }

    fn ecdsa_blob() -> Vec<u8> {
        let mut rest = wire_string(b"nistp256");
        rest.extend_from_slice(&wire_string(&[9u8; 65]));
        make_blob("ecdsa-sha2-nistp256", &rest)
    }

    #[test]
    fn base64_round_trips() {
        let cases: [&[u8]; 6] = [b"", b"a", b"ab", b"abc", b"abcd", b"hello world"];
        for case in cases {
            let encoded = base64_encode(case);
            assert_eq!(base64_decode(&encoded, false).unwrap(), case);
            assert_eq!(base64_decode(&encoded, true).unwrap(), case);
            let unpadded = encoded.trim_end_matches('=').to_owned();
            assert_eq!(base64_decode(&unpadded, true).unwrap(), case);
        }
        let binary: Vec<u8> = (0u8..=255).collect();
        let encoded = base64_encode(&binary);
        assert_eq!(base64_decode(&encoded, false).unwrap(), binary);
        let unpadded = encoded.trim_end_matches('=').to_owned();
        assert_eq!(base64_decode(&unpadded, true).unwrap(), binary);
        // Unpadded input that needs no padding is fine even when unpadded
        // input is otherwise disallowed.
        assert_eq!(base64_decode("YWJj", false).unwrap(), b"abc");
        assert_eq!(base64_decode("", false).unwrap(), b"");
    }

    #[test]
    fn base64_unpadded_requires_opt_in() {
        assert_eq!(base64_decode("YQ", true).unwrap(), b"a");
        assert_eq!(base64_decode("YWI", true).unwrap(), b"ab");
        assert!(base64_decode("YQ", false).is_err());
        assert!(base64_decode("YWI", false).is_err());
        assert_eq!(base64_decode("YQ==", false).unwrap(), b"a");
        assert_eq!(base64_decode("YWI=", false).unwrap(), b"ab");
    }

    #[test]
    fn base64_rejects_invalid_input() {
        // Invalid characters and whitespace.
        assert!(base64_decode("YWJ*", true).is_err());
        assert!(base64_decode("YW Jj", true).is_err());
        assert!(base64_decode("YW\tJj", true).is_err());
        assert!(base64_decode("YWJj\n", true).is_err());
        assert!(base64_decode("YW-J", true).is_err());
        assert!(base64_decode("YW_J", true).is_err());
        // Invalid lengths.
        assert!(base64_decode("A", true).is_err());
        assert!(base64_decode("AAAAA", true).is_err());
        assert!(base64_decode("YQ=", true).is_err());
        assert!(base64_decode("YWI", false).is_err());
        // Padding not at the end / excess padding.
        assert!(base64_decode("Y=Q=", true).is_err());
        assert!(base64_decode("YQ==YQ==", true).is_err());
        assert!(base64_decode("====", true).is_err());
        assert!(base64_decode("Y===", true).is_err());
        assert!(base64_decode("=YQ=", true).is_err());
    }

    #[test]
    fn base64_rejects_non_zero_trailing_pad_bits() {
        // "a" = "YQ=="; 'R' sets a low unused bit.
        assert!(base64_decode("YR==", true).is_err());
        assert!(base64_decode("YR", true).is_err());
        // "ab" = "YWI="; 'J' sets a low unused bit.
        assert!(base64_decode("YWJ=", true).is_err());
        assert!(base64_decode("YWJ", true).is_err());
        // The canonical forms pass.
        assert_eq!(base64_decode("YQ==", true).unwrap(), b"a");
        assert_eq!(base64_decode("YWI=", true).unwrap(), b"ab");
    }

    #[test]
    fn fingerprint_of_empty_blob() {
        assert_eq!(
            ssh_fingerprint(b""),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn parse_sha256_fingerprint_unpadded_and_padded() {
        let fp = ssh_fingerprint(&ed25519_blob());
        let parsed = parse_ssh_key_spec(&fp).unwrap();
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.signing_key, None);
        // Padded form (32 bytes encodes with a single '=').
        let padded = format!("{fp}=");
        let parsed = parse_ssh_key_spec(&padded).unwrap();
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.signing_key, None);
        // Surrounding whitespace is trimmed.
        let parsed = parse_ssh_key_spec(&format!("  {fp}  ")).unwrap();
        assert_eq!(parsed.fingerprint, fp);
    }

    #[test]
    fn parse_sha256_wrong_length_rejected() {
        let short = base64_encode(&[1u8; 16]);
        let spec = format!("SHA256:{}", short.trim_end_matches('='));
        assert!(parse_ssh_key_spec(&spec).is_err());
        let long = base64_encode(&[1u8; 33]);
        let spec = format!("SHA256:{}", long.trim_end_matches('='));
        assert!(parse_ssh_key_spec(&spec).is_err());
        assert!(parse_ssh_key_spec("SHA256:").is_err());
        assert!(parse_ssh_key_spec("SHA256:not*base64").is_err());
    }

    #[test]
    fn parse_inline_ed25519() {
        let blob = ed25519_blob();
        let line = format!("ssh-ed25519 {} user@example", base64_encode(&blob));
        let parsed = parse_ssh_key_spec(&line).unwrap();
        assert_eq!(parsed.fingerprint, ssh_fingerprint(&blob));
        assert_eq!(
            parsed.signing_key,
            Some(format!("key::ssh-ed25519 {}", base64_encode(&blob)))
        );
    }

    #[test]
    fn parse_inline_ecdsa() {
        let blob = ecdsa_blob();
        let line = format!("ecdsa-sha2-nistp256 {}", base64_encode(&blob));
        let parsed = parse_ssh_key_spec(&line).unwrap();
        assert_eq!(parsed.fingerprint, ssh_fingerprint(&blob));
        assert_eq!(
            parsed.signing_key,
            Some(format!("key::ecdsa-sha2-nistp256 {}", base64_encode(&blob)))
        );
    }

    #[test]
    fn parse_inline_key_prefix() {
        let blob = ed25519_blob();
        let b64 = base64_encode(&blob);
        for spec in [
            format!("key::ssh-ed25519 {b64}"),
            format!("key::ssh-ed25519 {b64} a comment"),
        ] {
            let parsed = parse_ssh_key_spec(&spec).unwrap();
            assert_eq!(parsed.fingerprint, ssh_fingerprint(&blob));
            assert_eq!(parsed.signing_key, Some(format!("key::ssh-ed25519 {b64}")));
        }
        // Unpadded blob is rejected in the inline form.
        let unpadded = b64.trim_end_matches('=');
        if unpadded != b64 {
            assert!(parse_ssh_key_spec(&format!("ssh-ed25519 {unpadded}")).is_err());
        }
    }

    #[test]
    fn parse_inline_wire_type_mismatch_rejected() {
        let blob = make_blob("ssh-rsa", &[1u8, 2, 3, 4]);
        let line = format!("ssh-ed25519 {}", base64_encode(&blob));
        assert!(parse_ssh_key_spec(&line).is_err());
        // Wire type with nothing after it is also rejected.
        let bare = wire_string(b"ssh-ed25519");
        let line = format!("ssh-ed25519 {}", base64_encode(&bare));
        assert!(parse_ssh_key_spec(&line).is_err());
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_ssh_key_spec("").is_err());
        assert!(parse_ssh_key_spec("   ").is_err());
        assert!(parse_ssh_key_spec("ssh-ed25519").is_err());
        assert!(parse_ssh_key_spec("onlyoneword").is_err());
        assert!(parse_ssh_key_spec("ssh-ed25519 QUJD\nMORE").is_err());
    }

    #[test]
    fn parse_private_key_rejected_without_echoing_secret() {
        let cases = [
            "-----BEGIN OPENSSH PRIVATE KEY----- SECRET-MARKER-ONE",
            "-----BEGIN RSA PRIVATE KEY----- SECRET-MARKER-ONE",
            "PuTTY-User-Key-File-2: ssh-rsa SECRET-MARKER-ONE",
        ];
        for spec in cases {
            let err = parse_ssh_key_spec(spec).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("SECRET-MARKER-ONE"),
                "error echoed secret: {msg}"
            );
        }
        // A multi-line private key is rejected too (embedded newline).
        let multi = "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-MARKER-ONE\n-----END OPENSSH PRIVATE KEY-----";
        let err = parse_ssh_key_spec(multi).unwrap_err();
        assert!(!format!("{err:#}").contains("SECRET-MARKER-ONE"));
    }

    fn write_pub(dir: &Path, name: &str, content: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn resolve_valid_pub_file() {
        let dir = tempfile::tempdir().unwrap();
        let blob = ed25519_blob();
        let content = format!(
            "# a comment line\n\nssh-ed25519 {} user@example\n",
            base64_encode(&blob)
        );
        let path = write_pub(dir.path(), "id_test.pub", &content);
        let spec = path.to_str().unwrap();
        let parsed = resolve_ssh_key_spec(spec).unwrap();
        assert_eq!(parsed.fingerprint, ssh_fingerprint(&blob));
        assert_eq!(
            parsed.signing_key,
            Some(format!("key::ssh-ed25519 {}", base64_encode(&blob)))
        );
    }

    #[test]
    fn resolve_pub_file_with_private_key_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let content = "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-FILE-MARKER\n-----END OPENSSH PRIVATE KEY-----\n";
        let path = write_pub(dir.path(), "id_bad.pub", content);
        let err = resolve_ssh_key_spec(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("id_bad.pub"),
            "error should name the path: {msg}"
        );
        assert!(
            !msg.contains("SECRET-FILE-MARKER"),
            "error echoed secret: {msg}"
        );
    }

    #[test]
    fn resolve_multi_key_pub_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let blob = ed25519_blob();
        let line = format!("ssh-ed25519 {}", base64_encode(&blob));
        let content = format!("{line}\n{line}\n");
        let path = write_pub(dir.path(), "id_multi.pub", &content);
        let err = resolve_ssh_key_spec(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("id_multi.pub"), "{msg}");
    }

    #[test]
    fn resolve_non_file_specs_pass_through() {
        let blob = ed25519_blob();
        let line = format!("ssh-ed25519 {}", base64_encode(&blob));
        assert_eq!(
            resolve_ssh_key_spec(&line).unwrap(),
            parse_ssh_key_spec(&line).unwrap()
        );
        let fp = ssh_fingerprint(&blob);
        assert_eq!(resolve_ssh_key_spec(&fp).unwrap().fingerprint, fp);
        // Private key text is refused before any path handling.
        let err = resolve_ssh_key_spec("-----BEGIN OPENSSH PRIVATE KEY----- SECRET-RESOLVE-MARKER")
            .unwrap_err();
        assert!(!format!("{err:#}").contains("SECRET-RESOLVE-MARKER"));
    }

    /// A fake host agent: answers one REQUEST_IDENTITIES with `reply`.
    fn fake_agent(reply: Vec<u8>) -> (String, std::thread::JoinHandle<()>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let sock = path.to_str().unwrap().to_owned();
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let req = read_msg(&mut conn).unwrap();
            assert_eq!(req, vec![SSH_AGENTC_REQUEST_IDENTITIES]);
            write_msg(&mut conn, &reply).unwrap();
        });
        (sock, handle, dir)
    }

    fn identities_reply(blobs: &[Vec<u8>], trailing: &[u8]) -> Vec<u8> {
        let mut v = vec![SSH_AGENT_IDENTITIES_ANSWER];
        v.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
        for blob in blobs {
            v.extend_from_slice(&wire_string(blob));
            v.extend_from_slice(&wire_string(b"a comment"));
        }
        v.extend_from_slice(trailing);
        v
    }

    #[test]
    fn list_host_identities_enumerates() {
        let blob1 = ed25519_blob();
        let blob2 = ecdsa_blob();
        let reply = identities_reply(&[blob1.clone(), blob2.clone()], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        let identities = list_host_identities(&sock).unwrap();
        agent.join().unwrap();
        assert_eq!(identities.len(), 2);
        assert_eq!(identities[0].fingerprint, ssh_fingerprint(&blob1));
        assert_eq!(identities[0].key_type, "ssh-ed25519");
        assert_eq!(identities[0].base64_blob, base64_encode(&blob1));
        assert_eq!(
            identities[0].signing_key(),
            format!("key::ssh-ed25519 {}", base64_encode(&blob1))
        );
        assert_eq!(identities[1].fingerprint, ssh_fingerprint(&blob2));
        assert_eq!(identities[1].key_type, "ecdsa-sha2-nistp256");
        assert_eq!(
            identities[1].signing_key(),
            format!("key::ecdsa-sha2-nistp256 {}", base64_encode(&blob2))
        );
    }

    #[test]
    fn list_host_identities_empty() {
        let reply = identities_reply(&[], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        assert_eq!(list_host_identities(&sock).unwrap(), Vec::new());
        agent.join().unwrap();
    }

    #[test]
    fn list_host_identities_failure_reply_is_error() {
        // SSH_AGENT_FAILURE (5).
        let (sock, agent, _dir) = fake_agent(vec![5]);
        assert!(list_host_identities(&sock).is_err());
        agent.join().unwrap();
    }

    #[test]
    fn list_host_identities_trailing_bytes_is_error() {
        let reply = identities_reply(&[ed25519_blob()], b"\xff");
        let (sock, agent, _dir) = fake_agent(reply);
        assert!(list_host_identities(&sock).is_err());
        agent.join().unwrap();
    }

    #[test]
    fn merge_ssh_config_normalizes_and_deduplicates_preserving_order() {
        let blob1 = ed25519_blob();
        let blob2 = ecdsa_blob();
        let fp1 = ssh_fingerprint(&blob1);
        let fp2 = ssh_fingerprint(&blob2);
        let inline1 = format!("ssh-ed25519 {}", base64_encode(&blob1));
        let profile = crate::profile::SshConfig {
            agent: false,
            keys: vec![inline1],
            socket: None,
            git_sign: false,
        };
        // CLI duplicate of the profile fingerprint, plus a second key.
        let cli_keys = vec![fp1.clone(), fp2.clone()];
        let merged = merge_ssh_config(Some(profile), false, &cli_keys, false, None)
            .unwrap()
            .expect("agent enabled by CLI keys");
        assert!(merged.agent);
        assert_eq!(merged.keys, vec![fp1, fp2]);
        assert_eq!(merged.socket, None);
        assert!(!merged.git_sign);
    }

    #[test]
    fn merge_ssh_config_rejects_socket_without_agent() {
        let err = merge_ssh_config(None, false, &[], false, Some("/tmp/agent.sock")).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "--ssh-agent-socket requires --ssh-agent, --ssh-key, --git-sign, or [ssh] agent = true"
        );
        // Without a socket and without any agent opt-in, merging is a no-op.
        assert_eq!(
            merge_ssh_config(None, false, &[], false, None).unwrap(),
            None
        );
    }

    #[test]
    fn select_git_signing_key_auto_selects_single_key_and_narrows_allowlist() {
        let blob = ed25519_blob();
        let fp = ssh_fingerprint(&blob);
        let reply = identities_reply(&[blob], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        let (selected, allowlist) = select_git_signing_key(&sock, &[]).unwrap();
        agent.join().unwrap();
        assert_eq!(selected.fingerprint, fp);
        assert_eq!(allowlist, vec![fp]);
    }

    #[test]
    fn select_git_signing_key_errors_on_zero_and_multiple_keys_without_allowlist() {
        let (sock, agent, _dir) = fake_agent(identities_reply(&[], &[]));
        let err = select_git_signing_key(&sock, &[]).unwrap_err();
        agent.join().unwrap();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--git-sign requires at least one key loaded in host agent"),
            "{msg}"
        );
        assert!(msg.contains(&sock), "{msg}");

        let reply = identities_reply(&[ed25519_blob(), ecdsa_blob()], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        let err = select_git_signing_key(&sock, &[]).unwrap_err();
        agent.join().unwrap();
        let msg = format!("{err:#}");
        assert!(msg.contains("has 2 keys loaded"), "{msg}");
        assert!(
            msg.contains("pass --ssh-key <FP_OR_PUB_FILE> to select the signing key"),
            "{msg}"
        );
    }

    #[test]
    fn select_git_signing_key_selects_first_allowlisted_and_errors_when_missing() {
        let blob1 = ed25519_blob();
        let blob2 = ecdsa_blob();
        let fp1 = ssh_fingerprint(&blob1);
        let fp2 = ssh_fingerprint(&blob2);

        let reply = identities_reply(&[blob1.clone(), blob2.clone()], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        let allowlist = vec![fp2.clone(), fp1.clone()];
        let (selected, returned) = select_git_signing_key(&sock, &allowlist).unwrap();
        agent.join().unwrap();
        assert_eq!(selected.fingerprint, fp2);
        assert_eq!(returned, allowlist);

        let missing = ssh_fingerprint(&make_blob("ssh-ed25519", &[42u8; 32]));
        let reply = identities_reply(&[blob1], &[]);
        let (sock, agent, _dir) = fake_agent(reply);
        let err = select_git_signing_key(&sock, std::slice::from_ref(&missing)).unwrap_err();
        agent.join().unwrap();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!(
                "signing key {missing} is not loaded in host agent {sock}"
            )),
            "{msg}"
        );
    }

    #[test]
    fn build_git_sign_env_defaults_sets_signing_and_respects_explicit_user_flags() {
        let blob = ed25519_blob();
        let selected = AgentIdentity {
            fingerprint: ssh_fingerprint(&blob),
            key_type: "ssh-ed25519".to_owned(),
            base64_blob: base64_encode(&blob),
        };
        let existing_env = std::collections::BTreeMap::new();
        let defaults = build_git_sign_env_defaults(
            Some(&selected),
            Some("Ada Lovelace"),
            Some("ada@example.com"),
            &existing_env,
        );
        assert_eq!(
            defaults,
            vec![
                ("gpg.format".to_owned(), "ssh".to_owned()),
                ("user.signingkey".to_owned(), selected.signing_key()),
                ("commit.gpgsign".to_owned(), "true".to_owned()),
                ("tag.gpgsign".to_owned(), "true".to_owned()),
                ("user.name".to_owned(), "Ada Lovelace".to_owned()),
                ("user.email".to_owned(), "ada@example.com".to_owned()),
            ]
        );
    }
}
