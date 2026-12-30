//! Unified Nostr secret key (`nsec`) resolution, CLI key management (`nf key`),
//! and loopback OAuth-style browser linking (`nf login`).

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ring::{aead, agreement, hkdf, rand as ring_rand};
use serde_json::{json, Value};

use crate::args::{flag, has_flag, ParsedArgs};
use crate::bech32::{decode_secret_key, encode_npub, encode_nsec};
use crate::cli::Res;
use crate::util::{env_nsec, write_json_pretty, write_secret_file};

pub const NKEY_FILE_NAME: &str = "nkey";
pub const LEGACY_KEY_FILE_NAME: &str = "publisher.key";
pub const DEFAULT_LOGIN_ORIGIN: &str = "https://nostrface.co";
pub const LOGIN_TIMEOUT_SECS: u64 = 180;
pub const LOGIN_PROTOCOL_VERSION: u64 = 1;
pub const MAX_LOGIN_FAILED_ATTEMPTS: u8 = 3;

const MAX_CALLBACK_HEADER_BYTES: usize = 16 * 1024;
const MAX_CALLBACK_BODY_BYTES: usize = 4096;
const CONFIRM_CODE_LEN: usize = 6;
const CONFIRM_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const HKDF_INFO_PREFIX: &str = "nostrface-cli-auth-v1:";
const ALLOWED_PUBLIC_ORIGINS: &[&str] = &[
    "https://nostrface.co",
    "https://nostrface.cx",
    "https://nostrface.codeberg.page",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKey {
    pub secret: [u8; 32],
    pub nsec: String,
    pub npub: String,
    pub source: &'static str,
    pub path: Option<PathBuf>,
}

impl ResolvedKey {
    pub fn from_secret(
        secret: [u8; 32],
        source: &'static str,
        path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let nsec = encode_nsec(&secret);
        let pubkey = nf_core::event::pubkey_from_secret(&secret);
        let npub = encode_npub(&pubkey)?;
        Ok(Self {
            secret,
            nsec,
            npub,
            source,
            path,
        })
    }

    pub fn pubkey_hex(&self) -> String {
        nf_core::event::pubkey_from_secret(&self.secret)
    }
}

fn env_is_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let low = v.trim().to_ascii_lowercase();
            low == "1" || low == "true"
        })
        .unwrap_or(false)
}

fn env_non_empty(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

/// True when `NF_NO_SAVED_KEY=1` (or `true`) is set, disabling fallback to
/// saved `~/.config/nostrface/nkey` / `publisher.key` and silent auto-generation.
pub fn saved_key_disabled() -> bool {
    env_is_truthy("NF_NO_SAVED_KEY")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn command_in_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o111 != 0 {
                        return true;
                    }
                }
                #[cfg(not(unix))]
                return true;
            }
        }
    }
    false
}

/// Detect whether this environment can launch a local desktop browser.
/// Returns `false` when `NF_NO_BROWSER=1|true`, over SSH, or on headless Linux without display/opener.
pub fn can_launch_browser() -> bool {
    if env_is_truthy("NF_NO_BROWSER") {
        return false;
    }
    if env_non_empty("SSH_CONNECTION") || env_non_empty("SSH_TTY") || env_non_empty("SSH_CLIENT") {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let has_display = env_non_empty("DISPLAY") || env_non_empty("WAYLAND_DISPLAY");
        if has_display
            && (command_in_path("xdg-open")
                || command_in_path("gio")
                || command_in_path("sensible-browser"))
        {
            return true;
        }
        if env_non_empty("WSL_DISTRO_NAME")
            && (command_in_path("wslview") || command_in_path("cmd.exe"))
        {
            return true;
        }
        false
    }
}

/// Config directory for NostrFace key/state files:
/// `$NF_CONFIG_DIR` if set, otherwise parent of `pledge::default_config_path(None)`
/// (i.e. `$XDG_CONFIG_HOME/nostrface` or `~/.config/nostrface`).
pub fn config_dir() -> PathBuf {
    if let Ok(cfg) = std::env::var("NF_CONFIG_DIR") {
        let trimmed = cfg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    crate::pledge::default_config_path(None)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Canonical saved Nostr secret key path: `~/.config/nostrface/nkey`.
pub fn default_nkey_path() -> PathBuf {
    config_dir().join(NKEY_FILE_NAME)
}

/// Legacy publisher key path: `~/.config/nostrface/publisher.key`.
pub fn legacy_publisher_key_path() -> PathBuf {
    config_dir().join(LEGACY_KEY_FILE_NAME)
}

/// Preferred identity key file path when `--key-file` is omitted (`nf claim`, `nf profile`):
/// checks `nkey` first, falls back to existing `publisher.key`, and creates new keys at `nkey`.
pub fn resolve_default_identity_key_path() -> PathBuf {
    resolve_default_identity_key_path_in(&default_nkey_path(), &legacy_publisher_key_path())
}

fn resolve_default_identity_key_path_in(nkey: &Path, legacy: &Path) -> PathBuf {
    if nkey.exists() {
        nkey.to_path_buf()
    } else if legacy.exists() {
        legacy.to_path_buf()
    } else {
        nkey.to_path_buf()
    }
}

fn read_key_file(path: &Path, label: &str) -> Result<Option<[u8; 32]>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let sk = decode_secret_key(trimmed)
        .map_err(|e| format!("invalid key in {}: {e}", path.display()))?;
    Ok(Some(sk))
}

/// Resolve a Nostr signing key from explicit CLI flags or environment only:
/// 1. `--nsec`
/// 2. `--nsec-file <path>`
/// 3. `NF_NSEC` / `OW_NSEC` env
pub fn resolve_explicit_or_env_nsec(
    explicit_nsec: Option<&str>,
    nsec_file: Option<&str>,
) -> Result<Option<ResolvedKey>, String> {
    resolve_explicit_or_env_nsec_with(explicit_nsec, nsec_file, env_nsec().as_deref())
}

fn resolve_explicit_or_env_nsec_with(
    explicit_nsec: Option<&str>,
    nsec_file: Option<&str>,
    env_val: Option<&str>,
) -> Result<Option<ResolvedKey>, String> {
    if let Some(raw) = explicit_nsec.map(str::trim).filter(|s| !s.is_empty()) {
        let sk = decode_secret_key(raw)?;
        return Ok(Some(ResolvedKey::from_secret(sk, "--nsec", None)?));
    }

    if let Some(raw_path) = nsec_file.map(str::trim).filter(|s| !s.is_empty()) {
        if raw_path == "true" {
            return Err("--nsec-file requires a file path".to_string());
        }
        let path = PathBuf::from(raw_path);
        let sk = read_key_file(&path, "--nsec-file")?
            .ok_or_else(|| format!("--nsec-file {} is empty", path.display()))?;
        return Ok(Some(ResolvedKey::from_secret(
            sk,
            "--nsec-file",
            Some(path),
        )?));
    }

    if let Some(raw_env) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        let sk = decode_secret_key(raw_env)?;
        return Ok(Some(ResolvedKey::from_secret(sk, "env", None)?));
    }

    Ok(None)
}

/// Resolve a Nostr signing key with strict priority:
/// 1. `--nsec`
/// 2. `--nsec-file <path>`
/// 3. `NF_NSEC` / `OW_NSEC` env
/// 4. Saved `~/.config/nostrface/nkey` (unless `NF_NO_SAVED_KEY=1`)
/// 5. Legacy `~/.config/nostrface/publisher.key` (unless `NF_NO_SAVED_KEY=1`)
pub fn resolve_nsec(
    explicit_nsec: Option<&str>,
    nsec_file: Option<&str>,
) -> Result<Option<ResolvedKey>, String> {
    if saved_key_disabled() {
        return resolve_explicit_or_env_nsec(explicit_nsec, nsec_file);
    }
    resolve_nsec_with(
        explicit_nsec,
        nsec_file,
        env_nsec().as_deref(),
        &default_nkey_path(),
        &legacy_publisher_key_path(),
    )
}

pub fn resolve_nsec_with(
    explicit_nsec: Option<&str>,
    nsec_file: Option<&str>,
    env_val: Option<&str>,
    nkey_path: &Path,
    legacy_path: &Path,
) -> Result<Option<ResolvedKey>, String> {
    if let Some(key) = resolve_explicit_or_env_nsec_with(explicit_nsec, nsec_file, env_val)? {
        return Ok(Some(key));
    }

    if nkey_path.exists() {
        if let Some(sk) = read_key_file(nkey_path, "nkey")? {
            return Ok(Some(ResolvedKey::from_secret(
                sk,
                "nkey",
                Some(nkey_path.to_path_buf()),
            )?));
        }
    }

    if legacy_path.exists() {
        if let Some(sk) = read_key_file(legacy_path, "publisher.key")? {
            return Ok(Some(ResolvedKey::from_secret(
                sk,
                "publisher.key",
                Some(legacy_path.to_path_buf()),
            )?));
        }
    }

    Ok(None)
}

pub fn missing_key_error(cmd_name: &str) -> String {
    if cmd_name.ends_with("--publish") {
        format!(
            "{cmd_name} requires --nsec nsec1... or NF_NSEC env \
             (or run 'nf login', 'nf key generate', 'nf key import', or pass --nsec-file)"
        )
    } else {
        format!(
            "{cmd_name}: --nsec nsec1... or NF_NSEC env is required \
             (or run 'nf login', 'nf key generate', 'nf key import', or pass --nsec-file)"
        )
    }
}

/// Atomically persist canonical `nsec1...\n` to `path` with `0o600` permissions + `O_NOFOLLOW`.
pub fn save_nkey_to(path: &Path, secret: &[u8; 32]) -> Result<ResolvedKey, String> {
    let nsec = encode_nsec(secret);
    write_secret_file(path, &format!("{nsec}\n"))
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    ResolvedKey::from_secret(*secret, "nkey", Some(path.to_path_buf()))
}

fn auto_generate_key_with_notice(
    target_path: &Path,
    notice_out: &mut dyn Write,
) -> Result<ResolvedKey, String> {
    let sk = nf_core::event::generate_secret_key()?;
    let key = save_nkey_to(target_path, &sk)?;
    let _ = writeln!(
        notice_out,
        "No Nostr signing key found — generated a new key automatically:"
    );
    let _ = writeln!(notice_out, "  npub:  {}", key.npub);
    let _ = writeln!(notice_out, "  saved: {} (chmod 600)", target_path.display());
    let _ = writeln!(
        notice_out,
        "  note:  Keep this file safely backed up (`nf key show --reveal` to view nsec, `nf key import` to replace)."
    );
    let _ = notice_out.flush();
    Ok(key)
}

/// Resolve a signing key for a command:
/// - Resolves via `--nsec > --nsec-file > NF_NSEC/OW_NSEC > nkey > publisher.key`.
/// - If `NF_NO_SAVED_KEY=1` (or `--dry-run`): fails fast with an actionable error.
/// - If interactive TTY + `can_launch_browser()` (and not `--json` / `--dry-run`):
///   shows the 4-option prompt (`[1] nf login / [2] Generate / [3] Paste / [q] Cancel`).
/// - Otherwise (headless/SSH/no-DISPLAY or non-interactive): silently generates a fresh key
///   at `nkey` (`0600`), prints a concise backup reminder to stderr, and proceeds immediately.
pub fn require_signing_key(
    args: &ParsedArgs,
    cmd_name: &str,
    allow_interactive: bool,
) -> Result<ResolvedKey, String> {
    let mut err = io::stderr();
    require_signing_key_with_notice(args, cmd_name, allow_interactive, &mut err)
}

fn require_signing_key_with_notice(
    args: &ParsedArgs,
    cmd_name: &str,
    allow_interactive: bool,
    notice_out: &mut dyn Write,
) -> Result<ResolvedKey, String> {
    let explicit = flag(args, "nsec");
    let nsec_file = flag(args, "nsec-file");
    if let Some(key) = resolve_nsec(explicit.as_deref(), nsec_file.as_deref())
        .map_err(|e| format!("{cmd_name}: {e}"))?
    {
        return Ok(key);
    }

    if saved_key_disabled() || has_flag(args, "dry-run") {
        return Err(missing_key_error(cmd_name));
    }

    let interactive_browser = allow_interactive
        && io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && can_launch_browser()
        && !has_flag(args, "json");

    if interactive_browser {
        if let Some(key) = prompt_for_key_interactive(&default_nkey_path())? {
            return Ok(key);
        }
        return Err(missing_key_error(cmd_name));
    }

    auto_generate_key_with_notice(&default_nkey_path(), notice_out)
        .map_err(|e| format!("{cmd_name}: {e}"))
}

fn prompt_for_key_interactive(target_path: &Path) -> Result<Option<ResolvedKey>, String> {
    let mut err = io::stderr();
    let _ = writeln!(
        err,
        "No Nostr signing key found ({}).",
        target_path.display()
    );
    let _ = writeln!(err, "  [1] Link browser key from nostrface.co (nf login)");
    let _ = writeln!(err, "  [2] Generate a fresh local key now");
    let _ = writeln!(err, "  [3] Paste existing nsec1...");
    let _ = writeln!(err, "  [q] Cancel");
    let _ = write!(err, "Choose [1/2/3/q]: ");
    let _ = err.flush();

    let mut choice = String::new();
    io::stdin()
        .read_line(&mut choice)
        .map_err(|e| format!("read choice: {e}"))?;
    match choice.trim().to_ascii_lowercase().as_str() {
        "1" => {
            let key = execute_login_flow(
                DEFAULT_LOGIN_ORIGIN,
                false,
                target_path,
                Duration::from_secs(LOGIN_TIMEOUT_SECS),
            )?;
            let _ = writeln!(
                err,
                "Linked {} (saved to {}, chmod 600)",
                key.npub,
                target_path.display()
            );
            Ok(Some(key))
        }
        "2" => {
            let sk = nf_core::event::generate_secret_key()?;
            let key = save_nkey_to(target_path, &sk)?;
            let _ = writeln!(err, "Generated new Nostr signing key:");
            let _ = writeln!(err, "  npub:  {}", key.npub);
            let _ = writeln!(err, "  saved: {} (chmod 600)", target_path.display());
            let _ = writeln!(
                err,
                "  note:  Keep this file safely backed up (`nf key show --reveal` to view nsec, `nf key import` to replace)."
            );
            Ok(Some(key))
        }
        "3" => {
            let raw = read_secret_from_tty("Paste nsec1... (or 64-char hex): ")?;
            let sk = decode_secret_key(&raw)?;
            let key = save_nkey_to(target_path, &sk)?;
            let _ = writeln!(
                err,
                "Imported {} (saved to {}, chmod 600)",
                key.npub,
                target_path.display()
            );
            Ok(Some(key))
        }
        _ => Ok(None),
    }
}

#[cfg(unix)]
struct EchoGuard {
    fd: libc::c_int,
    original: libc::termios,
    active: bool,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable(fd: libc::c_int) -> Option<Self> {
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return None;
            }
            let mut muted = orig;
            muted.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &muted) != 0 {
                return None;
            }
            Some(Self {
                fd,
                original: orig,
                active: true,
            })
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }
}

fn read_secret_from_tty(prompt: &str) -> Result<String, String> {
    let mut err = io::stderr();
    let _ = write!(err, "{prompt}");
    let _ = err.flush();

    #[cfg(unix)]
    let _guard = EchoGuard::disable(libc::STDIN_FILENO);

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("read secret key: {e}"))?;

    #[cfg(unix)]
    {
        drop(_guard);
        let _ = writeln!(err);
    }

    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("no secret key provided".to_string());
    }
    Ok(trimmed)
}

fn read_secret_from_stdin_pipe() -> Result<String, String> {
    let mut buf = Vec::new();
    io::stdin()
        .take((MAX_CALLBACK_BODY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > MAX_CALLBACK_BODY_BYTES {
        return Err("stdin secret input exceeds 4096 bytes".to_string());
    }
    let s = String::from_utf8(buf).map_err(|_| "stdin input is not valid UTF-8".to_string())?;
    let trimmed = s.trim().to_string();
    if trimmed.is_empty() {
        return Err("no secret key provided on stdin".to_string());
    }
    Ok(trimmed)
}

// ---------------------------------------------------------------------------
// Loopback OAuth-style `nf login`
// ---------------------------------------------------------------------------

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_loopback_http_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    if rest == "127.0.0.1" || rest == "localhost" {
        return true;
    }
    if let Some(port) = rest.strip_prefix("127.0.0.1:") {
        return is_valid_port(port);
    }
    if let Some(port) = rest.strip_prefix("localhost:") {
        return is_valid_port(port);
    }
    false
}

/// Normalize and validate `--origin` for `nf login`:
/// strips trailing slashes and requires `https://<host>[:port]` or `http://127.0.0.1[:port]`
/// / `http://localhost[:port]`.
pub fn normalize_login_origin(raw: Option<&str>) -> Result<String, String> {
    let trimmed = raw
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_LOGIN_ORIGIN);

    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'@'))
    {
        return Err(format!("login: invalid --origin \"{trimmed}\""));
    }

    if let Some(rest) = trimmed.strip_prefix("https://") {
        if rest.is_empty() || rest.contains('/') {
            return Err(format!(
                "login: invalid --origin \"{trimmed}\" (expected https://<host> without path)"
            ));
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(']') => (h, Some(p)),
            _ => (rest, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(format!("login: invalid --origin host \"{trimmed}\""));
        }
        if let Some(p) = port {
            if !is_valid_port(p) {
                return Err(format!("login: invalid --origin port \"{trimmed}\""));
            }
        }
        return Ok(trimmed.to_string());
    }

    if is_loopback_http_origin(trimmed) {
        return Ok(trimmed.to_string());
    }

    Err(format!(
        "login: --origin must be https://... or http://127.0.0.1 / http://localhost (got \"{trimmed}\")"
    ))
}

/// Validate the `Origin` header sent by the browser to `http://127.0.0.1:<port>/callback`.
pub fn is_allowed_callback_origin(origin: &str, configured_origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return false;
    }
    ALLOWED_PUBLIC_ORIGINS.contains(&trimmed)
        || trimmed == configured_origin
        || is_loopback_http_origin(trimmed)
}

struct Aes256KeyLen;

impl hkdf::KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Format a 6-character verification code as `XXX-XXX` for terminal display.
pub fn format_verification_code(code: &str) -> String {
    if code.len() == 6 {
        format!("{}-{}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

/// Build the `nf-cli-auth-v1` browser URL. The 6-character verification code is
/// NEVER placed in the URL — only `#port`, `state`, and ephemeral P-256 `pub`.
pub fn build_login_auth_url(origin: &str, port: u16, state: &str, cli_pub_hex: &str) -> String {
    format!("{origin}/cli-auth#port={port}&state={state}&pub={cli_pub_hex}")
}

#[derive(Debug, Clone)]
pub struct LoginChallenge {
    pub port: u16,
    pub state: String,
    pub code: String,
    pub code_display: String,
    pub cli_pub_hex: String,
    pub auth_url: String,
}

fn generate_login_state_and_code() -> Result<(String, String), String> {
    let mut state_bytes = [0u8; 16];
    nf_core::event::fill_random_bytes(&mut state_bytes)?;
    let state = hex::encode(state_bytes);

    let mut code_bytes = [0u8; CONFIRM_CODE_LEN];
    nf_core::event::fill_random_bytes(&mut code_bytes)?;
    let mut code = String::with_capacity(CONFIRM_CODE_LEN);
    for b in code_bytes {
        code.push(CONFIRM_CODE_ALPHABET[(b & 0x1f) as usize] as char);
    }
    Ok((state, code))
}

/// Bind `127.0.0.1:0` and generate an ephemeral P-256 ECDH keypair, state, and 6-char code.
pub fn prepare_login_challenge(
    origin: &str,
) -> Result<(TcpListener, LoginChallenge, agreement::EphemeralPrivateKey), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("login: bind 127.0.0.1:0 failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("login: local_addr failed: {e}"))?
        .port();
    let (state, code) = generate_login_state_and_code()?;
    let rng = ring_rand::SystemRandom::new();
    let cli_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
        .map_err(|_| "login: generate P-256 ephemeral key failed".to_string())?;
    let cli_pub = cli_priv
        .compute_public_key()
        .map_err(|_| "login: compute P-256 public key failed".to_string())?;
    let pub_bytes = cli_pub.as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("login: unexpected P-256 public key encoding".to_string());
    }
    let cli_pub_hex = hex::encode(pub_bytes);
    let code_display = format_verification_code(&code);
    let auth_url = build_login_auth_url(origin, port, &state, &cli_pub_hex);
    Ok((
        listener,
        LoginChallenge {
            port,
            state,
            code,
            code_display,
            cli_pub_hex,
            auth_url,
        },
        cli_priv,
    ))
}

/// Derive the 32-byte AES-256-GCM key via RFC 5869 HKDF-SHA256:
/// `salt = state.as_bytes()`, `IKM = shared_secret`, `info = "nostrface-cli-auth-v1:{code}"`, `L = 32`.
pub fn derive_login_aes_key(
    shared_secret: &[u8],
    state: &str,
    code: &str,
) -> Result<[u8; 32], String> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, state.as_bytes());
    let prk = salt.extract(shared_secret);
    let info_str = format!("{HKDF_INFO_PREFIX}{code}");
    let info = [info_str.as_bytes()];
    let okm = prk
        .expand(&info, Aes256KeyLen)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| "HKDF-SHA256 fill failed".to_string())?;
    Ok(key)
}

fn decrypt_login_ciphertext(
    aes_key: &[u8; 32],
    iv: &[u8; 12],
    aad_str: &str,
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, aes_key)
        .map_err(|_| "invalid AES-256 key".to_string())?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::assume_unique_for_key(*iv);
    let aad = aead::Aad::from(aad_str.as_bytes());
    let mut in_out = ct_and_tag.to_vec();
    let plaintext = key
        .open_in_place(nonce, aad, &mut in_out)
        .map_err(|_| "decryption failed (wrong verification code or tampered payload)".to_string())?;
    Ok(plaintext.to_vec())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn open_login_browser(url: &str) {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        || trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F)
    {
        return;
    }
    #[cfg(target_os = "macos")]
    let _ = Command::new("open")
        .arg(trimmed)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd")
        .args(["/c", "start", "", trimmed])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if env_non_empty("WSL_DISTRO_NAME") {
            if command_in_path("wslview") {
                let _ = Command::new("wslview")
                    .arg(trimmed)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                return;
            }
            if command_in_path("cmd.exe") {
                let _ = Command::new("cmd.exe")
                    .args(["/c", "start", "", trimmed])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                return;
            }
        }
        if command_in_path("xdg-open") {
            let _ = Command::new("xdg-open")
                .arg(trimmed)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        } else if command_in_path("gio") {
            let _ = Command::new("gio")
                .args(["open", trimmed])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        } else if command_in_path("sensible-browser") {
            let _ = Command::new("sensible-browser")
                .arg(trimmed)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

enum CallbackOutcome {
    Completed(ResolvedKey),
    Continue,
    Fatal(String),
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    cors_origin: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(origin) = cors_origin {
        head.push_str(&format!("Access-Control-Allow-Origin: {origin}\r\n"));
        head.push_str("Access-Control-Allow-Methods: POST, OPTIONS\r\n");
        head.push_str("Access-Control-Allow-Headers: Content-Type\r\n");
        head.push_str("Access-Control-Allow-Private-Network: true\r\n");
        head.push_str("Vary: Origin\r\n");
    }
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    cors_origin: Option<&str>,
    msg: &str,
) {
    let body = serde_json::to_vec(&json!({"ok": false, "error": msg})).unwrap_or_default();
    write_http_response(
        stream,
        status,
        reason,
        cors_origin,
        Some("application/json"),
        &body,
    );
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct LoginSession {
    expected_state: String,
    code: String,
    configured_origin: String,
    cli_priv: Option<agreement::EphemeralPrivateKey>,
    cached_ecdh: Option<(Vec<u8>, Vec<u8>)>,
    failed_attempts: u8,
}

impl LoginSession {
    fn derive_shared_secret(&mut self, browser_pub: &[u8]) -> Result<Vec<u8>, String> {
        if let Some((ref cached_pub, ref cached_secret)) = self.cached_ecdh {
            if constant_time_eq(cached_pub, browser_pub) {
                return Ok(cached_secret.clone());
            }
            return Err("browser public key mismatch".to_string());
        }
        let Some(priv_key) = self.cli_priv.take() else {
            return Err("ephemeral key unavailable".to_string());
        };
        let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, browser_pub);
        let shared = agreement::agree_ephemeral(priv_key, &peer_pub, |material| material.to_vec())
            .map_err(|_| "P-256 ECDH agreement failed".to_string())?;
        self.cached_ecdh = Some((browser_pub.to_vec(), shared.clone()));
        Ok(shared)
    }
}

fn fail_callback_attempt(
    stream: &mut TcpStream,
    session: &mut LoginSession,
    origin: &str,
    status: u16,
    reason: &str,
    msg: &str,
) -> CallbackOutcome {
    session.failed_attempts = session.failed_attempts.saturating_add(1);
    if session.failed_attempts >= MAX_LOGIN_FAILED_ATTEMPTS {
        write_json_error(
            stream,
            403,
            "Forbidden",
            Some(origin),
            "too many failed attempts; session closed",
        );
        return CallbackOutcome::Fatal(
            "login: too many failed attempts; session closed".to_string(),
        );
    }
    write_json_error(stream, status, reason, Some(origin), msg);
    CallbackOutcome::Continue
}

fn handle_callback_connection(
    stream: &mut TcpStream,
    session: &mut LoginSession,
    target_path: &Path,
) -> CallbackOutcome {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return CallbackOutcome::Continue,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_CALLBACK_HEADER_BYTES {
                    write_json_error(
                        stream,
                        431,
                        "Request Header Fields Too Large",
                        None,
                        "headers too large",
                    );
                    return CallbackOutcome::Continue;
                }
            }
            Err(_) => return CallbackOutcome::Continue,
        }
    };

    let header_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            write_json_error(stream, 400, "Bad Request", None, "invalid UTF-8 headers");
            return CallbackOutcome::Continue;
        }
    };

    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        write_json_error(stream, 400, "Bad Request", None, "empty request");
        return CallbackOutcome::Continue;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        write_json_error(stream, 400, "Bad Request", None, "malformed request line");
        return CallbackOutcome::Continue;
    };
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut origin: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            match k_lower.as_str() {
                "origin" => origin = Some(v_trim.to_string()),
                "content-length" => {
                    content_length = v_trim.parse::<usize>().ok();
                }
                "transfer-encoding" => has_transfer_encoding = true,
                _ => {}
            }
        }
    }

    let Some(origin_val) = origin.as_deref() else {
        write_json_error(stream, 403, "Forbidden", None, "origin not allowed");
        return CallbackOutcome::Continue;
    };
    if !is_allowed_callback_origin(origin_val, &session.configured_origin) {
        write_json_error(stream, 403, "Forbidden", None, "origin not allowed");
        return CallbackOutcome::Continue;
    }

    if path != "/callback" {
        write_json_error(stream, 404, "Not Found", Some(origin_val), "not found");
        return CallbackOutcome::Continue;
    }

    if method == "OPTIONS" {
        write_http_response(stream, 204, "No Content", Some(origin_val), None, b"");
        return CallbackOutcome::Continue;
    }

    if method != "POST" {
        write_json_error(
            stream,
            405,
            "Method Not Allowed",
            Some(origin_val),
            "method not allowed",
        );
        return CallbackOutcome::Continue;
    }

    if has_transfer_encoding {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "chunked encoding not supported",
        );
    }

    let Some(cl) = content_length else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            411,
            "Length Required",
            "Content-Length required",
        );
    };

    if cl > MAX_CALLBACK_BODY_BYTES {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            413,
            "Payload Too Large",
            "body exceeds 4096 byte limit",
        );
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(cl);
    let already = &buf[body_start..];
    if already.len() >= cl {
        body.extend_from_slice(&already[..cl]);
    } else {
        body.extend_from_slice(already);
        let remaining = cl - body.len();
        let mut tail = vec![0u8; remaining];
        if stream.read_exact(&mut tail).is_err() {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "incomplete request body",
            );
        }
        body.extend_from_slice(&tail);
    }

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "invalid JSON body",
            );
        }
    };

    // Enforce encrypted nf-cli-auth-v1 envelope (reject plaintext {state, nsec} payloads).
    if payload.get("v").and_then(|v| v.as_u64()) != Some(LOGIN_PROTOCOL_VERSION) {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "encrypted v=1 payload required",
        );
    }

    let Some(got_state) = payload.get("state").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "missing state",
        );
    };

    // Constant-time check top-level state BEFORE touching cli_priv.
    if !constant_time_eq(got_state.as_bytes(), session.expected_state.as_bytes()) {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            403,
            "Forbidden",
            "state mismatch",
        );
    }

    let Some(pub_hex) = payload.get("pub").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "missing pub",
        );
    };
    let pub_bytes = match hex::decode(pub_hex) {
        Ok(b) if pub_hex.len() == 130 && b.len() == 65 && b[0] == 0x04 => b,
        _ => {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "invalid pub (expected 130-char uncompressed P-256 hex)",
            );
        }
    };

    let Some(iv_hex) = payload.get("iv").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "missing iv",
        );
    };
    let iv_arr: [u8; 12] = match hex::decode(iv_hex) {
        Ok(b) if iv_hex.len() == 24 && b.len() == 12 => {
            let mut arr = [0u8; 12];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "invalid iv (expected 24-char hex)",
            );
        }
    };

    let Some(ct_hex) = payload.get("ct").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "missing ct",
        );
    };
    let ct_bytes = match hex::decode(ct_hex) {
        Ok(b) if b.len() >= aead::AES_256_GCM.tag_len() => b,
        _ => {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "invalid ct",
            );
        }
    };

    let shared_secret = match session.derive_shared_secret(&pub_bytes) {
        Ok(s) => s,
        Err(e) => {
            return fail_callback_attempt(stream, session, origin_val, 403, "Forbidden", &e);
        }
    };

    let aes_key = match derive_login_aes_key(&shared_secret, &session.expected_state, &session.code)
    {
        Ok(k) => k,
        Err(e) => {
            return fail_callback_attempt(stream, session, origin_val, 403, "Forbidden", &e);
        }
    };

    let aad_str = format!(
        "{}:{}",
        session.expected_state,
        pub_hex.to_ascii_lowercase()
    );
    let plaintext = match decrypt_login_ciphertext(&aes_key, &iv_arr, &aad_str, &ct_bytes) {
        Ok(pt) => pt,
        Err(e) => {
            return fail_callback_attempt(stream, session, origin_val, 403, "Forbidden", &e);
        }
    };

    let inner: Value = match serde_json::from_slice(&plaintext) {
        Ok(v) => v,
        Err(_) => {
            return fail_callback_attempt(
                stream,
                session,
                origin_val,
                400,
                "Bad Request",
                "invalid decrypted JSON payload",
            );
        }
    };

    if inner.get("v").and_then(|v| v.as_u64()) != Some(LOGIN_PROTOCOL_VERSION) {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            403,
            "Forbidden",
            "inner version mismatch",
        );
    }

    let Some(inner_state) = inner.get("state").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            403,
            "Forbidden",
            "missing inner state",
        );
    };
    if !constant_time_eq(inner_state.as_bytes(), session.expected_state.as_bytes()) {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            403,
            "Forbidden",
            "inner state mismatch",
        );
    }

    let Some(raw_nsec) = inner.get("nsec").and_then(|v| v.as_str()) else {
        return fail_callback_attempt(
            stream,
            session,
            origin_val,
            400,
            "Bad Request",
            "missing nsec",
        );
    };

    let sk = match decode_secret_key(raw_nsec) {
        Ok(s) => s,
        Err(e) => {
            return fail_callback_attempt(stream, session, origin_val, 400, "Bad Request", &e);
        }
    };

    let resolved = match save_nkey_to(target_path, &sk) {
        Ok(k) => k,
        Err(e) => {
            write_json_error(
                stream,
                500,
                "Internal Server Error",
                Some(origin_val),
                "failed to save key",
            );
            return CallbackOutcome::Fatal(format!("login: {e}"));
        }
    };

    let resp_body =
        serde_json::to_vec(&json!({"ok": true, "npub": resolved.npub})).unwrap_or_default();
    write_http_response(
        stream,
        200,
        "OK",
        Some(origin_val),
        Some("application/json"),
        &resp_body,
    );
    CallbackOutcome::Completed(resolved)
}

/// Run the loopback HTTP server until a valid encrypted `POST /callback` succeeds,
/// 3 failed attempts occur, or `timeout` elapses.
pub fn serve_login_callback(
    listener: TcpListener,
    cli_priv: agreement::EphemeralPrivateKey,
    expected_state: &str,
    code: &str,
    configured_origin: &str,
    target_path: &Path,
    timeout: Duration,
) -> Result<ResolvedKey, String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("login: set_nonblocking: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut session = LoginSession {
        expected_state: expected_state.to_string(),
        code: code.to_string(),
        configured_origin: configured_origin.to_string(),
        cli_priv: Some(cli_priv),
        cached_ecdh: None,
        failed_attempts: 0,
    };

    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                match handle_callback_connection(&mut stream, &mut session, target_path) {
                    CallbackOutcome::Completed(key) => return Ok(key),
                    CallbackOutcome::Continue => continue,
                    CallbackOutcome::Fatal(e) => return Err(e),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("login: accept failed: {e}")),
        }
    }

    Err(format!(
        "login: timed out after {}s waiting for browser confirmation",
        timeout.as_secs()
    ))
}

fn execute_login_flow(
    origin: &str,
    no_open: bool,
    target_path: &Path,
    timeout: Duration,
) -> Result<ResolvedKey, String> {
    let (listener, challenge, cli_priv) = prepare_login_challenge(origin)?;

    let mut err = io::stderr();
    let _ = writeln!(
        err,
        "NostrFace CLI Login (encrypted loopback 127.0.0.1:{})",
        challenge.port
    );
    let _ = writeln!(
        err,
        "  Verification code: {}   (type this into your browser — never sent in URL)",
        challenge.code_display
    );
    let _ = writeln!(err, "  Open in browser:   {}", challenge.auth_url);
    let _ = writeln!(err, "Waiting for browser approval (Ctrl+C to cancel)…");
    let _ = err.flush();

    if !no_open {
        open_login_browser(&challenge.auth_url);
    }

    serve_login_callback(
        listener,
        cli_priv,
        &challenge.state,
        &challenge.code,
        origin,
        target_path,
        timeout,
    )
}

// ---------------------------------------------------------------------------
// CLI subcommands: `nf login` and `nf key <show|login|generate|import|clear>`
// ---------------------------------------------------------------------------

pub fn run_login(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let mut err = io::stderr();
    run_login_with_notice(args, out, &mut err)
}

fn run_login_with_notice(
    args: &ParsedArgs,
    out: &mut dyn Write,
    notice_out: &mut dyn Write,
) -> Res<i32> {
    let origin = normalize_login_origin(flag(args, "origin").as_deref())?;
    let no_open = has_flag(args, "no-open");
    let target = default_nkey_path();

    // Headless / SSH / no-browser fallback (unless `--no-open` explicitly requested loopback URL).
    if !no_open && !can_launch_browser() {
        if let Some(existing) = resolve_nsec(None, None).map_err(|e| format!("login: {e}"))? {
            let pubkey = existing.pubkey_hex();
            let path_str = existing
                .path
                .as_ref()
                .map(|p| p.display().to_string());
            let _ = writeln!(
                notice_out,
                "No local browser detected; using existing Nostr key:"
            );
            let _ = writeln!(notice_out, "  npub:   {}", existing.npub);
            if let Some(ref p) = path_str {
                let _ = writeln!(notice_out, "  path:   {p}");
            }
            let _ = writeln!(
                notice_out,
                "  note:   Run `nf login --no-open` for manual URL/SSH port-forwarding or `nf key import` to replace."
            );
            let _ = notice_out.flush();
            write_json_pretty(
                out,
                &json!({
                    "ok": true,
                    "mode": "headless-existing",
                    "browserDetected": false,
                    "npub": existing.npub,
                    "pubkey": pubkey,
                    "source": existing.source,
                    "path": path_str,
                }),
            );
            return Ok(0);
        }

        let key = auto_generate_key_with_notice(&target, notice_out)
            .map_err(|e| format!("login: {e}"))?;
        let pubkey = key.pubkey_hex();
        let saved_path = target.display().to_string();
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "mode": "headless-generated",
                "generated": true,
                "browserDetected": false,
                "npub": key.npub,
                "pubkey": pubkey,
                "source": key.source,
                "path": saved_path,
            }),
        );
        return Ok(0);
    }

    let key = execute_login_flow(
        &origin,
        no_open,
        &target,
        Duration::from_secs(LOGIN_TIMEOUT_SECS),
    )?;
    let pubkey = key.pubkey_hex();
    let saved_path = key
        .path
        .as_deref()
        .unwrap_or(&target)
        .display()
        .to_string();

    let _ = writeln!(notice_out, "Logged in as {} (saved to {})", key.npub, saved_path);
    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "npub": key.npub,
            "pubkey": pubkey,
            "source": key.source,
            "path": saved_path,
        }),
    );
    Ok(0)
}

pub fn run_key(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let sub = args.positional.first().map(|s| s.as_str());
    match sub {
        None | Some("show") => run_key_show(args, out),
        Some("login") => run_login(args, out),
        Some("generate") => run_key_generate(args, out),
        Some("import") => run_key_import(args, out),
        Some("clear") => run_key_clear(out),
        Some(other) => Err(format!(
            "key: unknown subcommand \"{other}\" (expected show|login|generate|import|clear)"
        )
        .into()),
    }
}

pub fn run_key_show(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let reveal = has_flag(args, "reveal");
    let resolved = resolve_nsec(
        flag(args, "nsec").as_deref(),
        flag(args, "nsec-file").as_deref(),
    )
    .map_err(|e| format!("key show: {e}"))?;

    match resolved {
        Some(key) => {
            let pubkey = key.pubkey_hex();
            let path_val = key
                .path
                .as_ref()
                .map(|p| json!(p.display().to_string()))
                .unwrap_or(Value::Null);
            let mut payload = json!({
                "ok": true,
                "configured": true,
                "npub": key.npub,
                "pubkey": pubkey,
                "source": key.source,
                "path": path_val,
            });
            if reveal {
                payload["nsec"] = json!(key.nsec);
            }
            write_json_pretty(out, &payload);
            Ok(0)
        }
        None => {
            let default_path = default_nkey_path();
            write_json_pretty(
                out,
                &json!({
                    "ok": true,
                    "configured": false,
                    "npub": Value::Null,
                    "pubkey": Value::Null,
                    "source": "none",
                    "path": default_path.display().to_string(),
                }),
            );
            Ok(0)
        }
    }
}

pub fn generate_nkey_at(target: &Path, force: bool) -> Result<ResolvedKey, String> {
    if target.exists() && !force {
        return Err(format!(
            "key generate: {} already exists (pass --force to overwrite)",
            target.display()
        ));
    }
    let sk = nf_core::event::generate_secret_key()
        .map_err(|e| format!("key generate: {e}"))?;
    save_nkey_to(target, &sk).map_err(|e| format!("key generate: {e}"))
}

pub fn run_key_generate(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let target = default_nkey_path();
    let force = has_flag(args, "force");
    let key = generate_nkey_at(&target, force)?;
    let pubkey = key.pubkey_hex();
    let saved_path = target.display().to_string();

    eprintln!(
        "Generated Nostr key {} (saved to {}, chmod 600)",
        key.npub, saved_path
    );
    eprintln!(
        "Keep this file safely backed up (`nf key show --reveal` to view nsec, `nf key import` to replace)."
    );

    let mut payload = json!({
        "ok": true,
        "generated": true,
        "npub": key.npub,
        "pubkey": pubkey,
        "source": key.source,
        "path": saved_path,
    });
    if has_flag(args, "reveal") {
        payload["nsec"] = json!(key.nsec);
    }
    write_json_pretty(out, &payload);
    Ok(0)
}

pub fn import_nkey_to(raw_nsec: &str, target: &Path, force: bool) -> Result<ResolvedKey, String> {
    if target.exists() && !force {
        return Err(format!(
            "key import: {} already exists (pass --force to overwrite)",
            target.display()
        ));
    }
    let sk = decode_secret_key(raw_nsec).map_err(|e| format!("key import: {e}"))?;
    save_nkey_to(target, &sk).map_err(|e| format!("key import: {e}"))
}

pub fn run_key_import(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let target = default_nkey_path();
    let force = has_flag(args, "force");
    if target.exists() && !force {
        return Err(format!(
            "key import: {} already exists (pass --force to overwrite)",
            target.display()
        )
        .into());
    }

    let raw = if let Some(file_path) = flag(args, "nsec-file") {
        if file_path.trim() == "true" || file_path.trim().is_empty() {
            return Err("key import: --nsec-file requires a file path".into());
        }
        let content = fs::read_to_string(file_path.trim())
            .map_err(|e| format!("key import: read {}: {e}", file_path.trim()))?;
        let trimmed = content.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("key import: {} is empty", file_path.trim()).into());
        }
        trimmed
    } else if !io::stdin().is_terminal() {
        read_secret_from_stdin_pipe().map_err(|e| format!("key import: {e}"))?
    } else {
        read_secret_from_tty("Paste nsec1... (or 64-char hex): ")
            .map_err(|e| format!("key import: {e}"))?
    };

    let key = import_nkey_to(&raw, &target, force)?;
    let pubkey = key.pubkey_hex();
    let saved_path = target.display().to_string();

    eprintln!(
        "Imported Nostr key {} (saved to {}, chmod 600)",
        key.npub, saved_path
    );
    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "imported": true,
            "npub": key.npub,
            "pubkey": pubkey,
            "source": key.source,
            "path": saved_path,
        }),
    );
    Ok(0)
}

pub fn clear_nkey_at(target: &Path) -> Result<bool, String> {
    if target.exists() {
        fs::remove_file(target)
            .map_err(|e| format!("key clear: remove {}: {e}", target.display()))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn run_key_clear(out: &mut dyn Write) -> Res<i32> {
    let target = default_nkey_path();
    let removed = clear_nkey_at(&target)?;
    if removed {
        eprintln!("Removed saved key at {}", target.display());
    } else {
        eprintln!("No saved key at {}", target.display());
    }
    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "removed": removed,
            "path": target.display().to_string(),
        }),
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse_args;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvSnapshot {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvSnapshot {
        fn capture(keys: &[&'static str]) -> Self {
            let saved = keys
                .iter()
                .map(|&k| (k, std::env::var(k).ok()))
                .collect();
            Self { saved }
        }
    }

    impl Drop for EnvSnapshot {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    fn fresh_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nf-key-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key_for_byte(b: u8) -> ([u8; 32], String, String) {
        let sk = [b; 32];
        let nsec = encode_nsec(&sk);
        let pk = nf_core::event::pubkey_from_secret(&sk);
        let npub = encode_npub(&pk).unwrap();
        (sk, nsec, npub)
    }

    #[test]
    fn resolve_nsec_strict_priority_order() {
        let dir = fresh_temp_dir("priority");
        let nsec_file = dir.join("explicit.nsec");
        let nkey_path = dir.join("nkey");
        let legacy_path = dir.join("publisher.key");

        let (sk_flag, nsec_flag, npub_flag) = key_for_byte(0x11);
        let (sk_file, nsec_file_val, npub_file) = key_for_byte(0x22);
        let (sk_env, nsec_env, npub_env) = key_for_byte(0x33);
        let (sk_nkey, nsec_nkey, npub_nkey) = key_for_byte(0x44);
        let (sk_legacy, nsec_legacy, npub_legacy) = key_for_byte(0x55);

        write_secret_file(&nsec_file, &format!("  {nsec_file_val}  \n")).unwrap();
        write_secret_file(&nkey_path, &format!("{nsec_nkey}\n")).unwrap();
        write_secret_file(&legacy_path, &format!("{nsec_legacy}\n")).unwrap();

        // 1. --nsec beats everything
        let r1 = resolve_nsec_with(
            Some(&nsec_flag),
            Some(nsec_file.to_str().unwrap()),
            Some(&nsec_env),
            &nkey_path,
            &legacy_path,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r1.secret, sk_flag);
        assert_eq!(r1.npub, npub_flag);
        assert_eq!(r1.source, "--nsec");
        assert!(r1.path.is_none());

        // 2. --nsec-file beats env, nkey, publisher.key
        let r2 = resolve_nsec_with(
            None,
            Some(nsec_file.to_str().unwrap()),
            Some(&nsec_env),
            &nkey_path,
            &legacy_path,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r2.secret, sk_file);
        assert_eq!(r2.npub, npub_file);
        assert_eq!(r2.source, "--nsec-file");
        assert_eq!(r2.path.as_deref(), Some(nsec_file.as_path()));

        // 3. NF_NSEC / OW_NSEC env beats nkey and publisher.key
        let r3 = resolve_nsec_with(None, None, Some(&nsec_env), &nkey_path, &legacy_path)
            .unwrap()
            .unwrap();
        assert_eq!(r3.secret, sk_env);
        assert_eq!(r3.npub, npub_env);
        assert_eq!(r3.source, "env");

        // 4. saved nkey beats publisher.key
        let r4 = resolve_nsec_with(None, None, None, &nkey_path, &legacy_path)
            .unwrap()
            .unwrap();
        assert_eq!(r4.secret, sk_nkey);
        assert_eq!(r4.npub, npub_nkey);
        assert_eq!(r4.source, "nkey");
        assert_eq!(r4.path.as_deref(), Some(nkey_path.as_path()));

        // 5. legacy publisher.key used when nkey absent
        fs::remove_file(&nkey_path).unwrap();
        let r5 = resolve_nsec_with(None, None, None, &nkey_path, &legacy_path)
            .unwrap()
            .unwrap();
        assert_eq!(r5.secret, sk_legacy);
        assert_eq!(r5.npub, npub_legacy);
        assert_eq!(r5.source, "publisher.key");
        assert_eq!(r5.path.as_deref(), Some(legacy_path.as_path()));

        // 6. None when nothing configured
        fs::remove_file(&legacy_path).unwrap();
        assert!(resolve_nsec_with(None, None, None, &nkey_path, &legacy_path)
            .unwrap()
            .is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_generate_import_show_clear_lifecycle() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvSnapshot::capture(&[
            "NF_CONFIG_DIR",
            "NF_NSEC",
            "OW_NSEC",
            "NF_NO_SAVED_KEY",
        ]);
        let dir = fresh_temp_dir("lifecycle");
        std::env::set_var("NF_CONFIG_DIR", &dir);
        std::env::remove_var("NF_NSEC");
        std::env::remove_var("OW_NSEC");
        std::env::remove_var("NF_NO_SAVED_KEY");

        // Initially unconfigured
        let mut out = Vec::new();
        let rc = run_key(&parse_args(&["show".into()]), &mut out).unwrap();
        assert_eq!(rc, 0);
        let v0: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v0["configured"], false);
        assert_eq!(v0["source"], "none");
        assert!(v0.get("nsec").is_none());

        // Generate fresh key
        out.clear();
        let rc = run_key(&parse_args(&["generate".into()]), &mut out).unwrap();
        assert_eq!(rc, 0);
        let vgen: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vgen["generated"], true);
        let gen_npub = vgen["npub"].as_str().unwrap().to_string();
        assert!(gen_npub.starts_with("npub1"));
        assert!(vgen.get("nsec").is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("nkey")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses to overwrite without --force
        out.clear();
        let err = run_key(&parse_args(&["generate".into()]), &mut out).unwrap_err();
        assert!(err.0.contains("--force"), "err: {}", err.0);

        // Show without --reveal hides nsec
        out.clear();
        run_key(&parse_args(&["show".into()]), &mut out).unwrap();
        let vshow: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vshow["configured"], true);
        assert_eq!(vshow["npub"], gen_npub);
        assert_eq!(vshow["source"], "nkey");
        assert!(vshow.get("nsec").is_none());

        // Show with --reveal includes nsec
        out.clear();
        run_key(&parse_args(&["show".into(), "--reveal".into()]), &mut out).unwrap();
        let vrev: Value = serde_json::from_slice(&out).unwrap();
        assert!(vrev["nsec"].as_str().unwrap().starts_with("nsec1"));

        // Import from --nsec-file refuses overwrite without --force, succeeds with --force
        let (_sk, import_nsec, import_npub) = key_for_byte(0x77);
        let import_file = dir.join("import.key");
        write_secret_file(&import_file, &format!("{import_nsec}\n")).unwrap();

        out.clear();
        let err = run_key(
            &parse_args(&[
                "import".into(),
                "--nsec-file".into(),
                import_file.display().to_string(),
            ]),
            &mut out,
        )
        .unwrap_err();
        assert!(err.0.contains("--force"), "err: {}", err.0);

        out.clear();
        let rc = run_key(
            &parse_args(&[
                "import".into(),
                "--nsec-file".into(),
                import_file.display().to_string(),
                "--force".into(),
            ]),
            &mut out,
        )
        .unwrap();
        assert_eq!(rc, 0);
        let vimp: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vimp["imported"], true);
        assert_eq!(vimp["npub"], import_npub);

        // Show reflects imported key
        out.clear();
        run_key(&parse_args(&["show".into(), "--reveal".into()]), &mut out).unwrap();
        let vshow2: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vshow2["npub"], import_npub);
        assert_eq!(vshow2["nsec"], import_nsec);

        // Clear removes nkey
        out.clear();
        let rc = run_key(&parse_args(&["clear".into()]), &mut out).unwrap();
        assert_eq!(rc, 0);
        let vclr: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vclr["removed"], true);
        assert!(!dir.join("nkey").exists());

        // Second clear reports removed: false
        out.clear();
        let rc = run_key(&parse_args(&["clear".into()]), &mut out).unwrap();
        assert_eq!(rc, 0);
        let vclr2: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(vclr2["removed"], false);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_no_browser_auto_generates_key_with_backup_reminder_and_no_saved_key_fails_fast() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvSnapshot::capture(&[
            "NF_CONFIG_DIR",
            "NF_NSEC",
            "OW_NSEC",
            "NF_NO_BROWSER",
            "NF_NO_SAVED_KEY",
            "SSH_CONNECTION",
            "SSH_TTY",
            "SSH_CLIENT",
        ]);
        let dir = fresh_temp_dir("headless");
        std::env::set_var("NF_CONFIG_DIR", &dir);
        std::env::remove_var("NF_NSEC");
        std::env::remove_var("OW_NSEC");
        std::env::set_var("NF_NO_BROWSER", "1");
        std::env::remove_var("NF_NO_SAVED_KEY");

        assert!(!can_launch_browser());

        // 1. NF_NO_SAVED_KEY=1 fails fast with actionable error without generating a key
        std::env::set_var("NF_NO_SAVED_KEY", "1");
        let mut notice = Vec::new();
        let err = require_signing_key_with_notice(&parse_args(&[]), "publish", true, &mut notice)
            .unwrap_err();
        assert!(err.contains("--nsec"), "err: {err}");
        assert!(err.contains("--nsec-file"), "err: {err}");
        assert!(err.contains("NF_NSEC"), "err: {err}");
        assert!(err.contains("nf login"), "err: {err}");
        assert!(err.contains("nf key generate"), "err: {err}");
        assert!(!dir.join("nkey").exists(), "must not create key when NF_NO_SAVED_KEY=1");

        // 2. Without NF_NO_SAVED_KEY, NF_NO_BROWSER=1 silently generates key & prints backup notice to stderr
        std::env::remove_var("NF_NO_SAVED_KEY");
        notice.clear();
        let generated =
            require_signing_key_with_notice(&parse_args(&[]), "publish", true, &mut notice)
                .expect("headless auto-generate");
        assert!(generated.npub.starts_with("npub1"));
        assert_eq!(generated.source, "nkey");
        assert!(dir.join("nkey").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("nkey")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let notice_str = String::from_utf8(notice).unwrap();
        assert!(
            notice_str.contains("generated a new key automatically"),
            "notice: {notice_str}"
        );
        assert!(notice_str.contains(&generated.npub), "notice: {notice_str}");
        assert!(notice_str.contains("chmod 600"), "notice: {notice_str}");
        assert!(
            notice_str.contains("nf key show --reveal"),
            "notice: {notice_str}"
        );
        assert!(notice_str.contains("nf key import"), "notice: {notice_str}");

        // 3. `nf login` with NF_NO_BROWSER=1 and existing key prints existing key + manual hint
        let mut out = Vec::new();
        let mut login_notice = Vec::new();
        let rc = run_login_with_notice(&parse_args(&[]), &mut out, &mut login_notice).unwrap();
        assert_eq!(rc, 0);
        let v_existing: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v_existing["ok"], true);
        assert_eq!(v_existing["mode"], "headless-existing");
        assert_eq!(v_existing["browserDetected"], false);
        assert_eq!(v_existing["npub"], generated.npub);
        let ln_str = String::from_utf8(login_notice).unwrap();
        assert!(ln_str.contains("nf login --no-open"), "notice: {ln_str}");

        // 4. `nf login` with NF_NO_BROWSER=1 and no existing key generates a new key cleanly
        fs::remove_file(dir.join("nkey")).unwrap();
        out.clear();
        let mut login_notice2 = Vec::new();
        let rc = run_login_with_notice(&parse_args(&[]), &mut out, &mut login_notice2).unwrap();
        assert_eq!(rc, 0);
        let v_gen: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v_gen["ok"], true);
        assert_eq!(v_gen["mode"], "headless-generated");
        assert_eq!(v_gen["generated"], true);
        assert_eq!(v_gen["browserDetected"], false);
        assert!(v_gen["npub"].as_str().unwrap().starts_with("npub1"));
        assert!(dir.join("nkey").exists());
        let ln_str2 = String::from_utf8(login_notice2).unwrap();
        assert!(ln_str2.contains("Keep this file safely backed up"), "notice: {ln_str2}");

        // 5. SSH env vars also disable browser launching
        std::env::remove_var("NF_NO_BROWSER");
        std::env::set_var("SSH_CONNECTION", "1.2.3.4 55555 5.6.7.8 22");
        assert!(!can_launch_browser());

        let _ = fs::remove_dir_all(&dir);
    }

    fn send_raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    }

    fn post_json_http(port: u16, origin: &str, body: &str) -> String {
        send_raw_http(
            port,
            &format!(
                "POST /callback HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: {origin}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 \r\n\
                 {body}",
                body.len()
            ),
        )
    }

    /// Encrypt an `nf-cli-auth-v1` callback envelope using the browser's shared secret
    /// (allowing multiple retries with the same `browser_pub_hex`, matching browser behavior).
    fn encrypt_callback_envelope(
        browser_pub_hex: &str,
        shared_secret: &[u8],
        outer_state: &str,
        inner_state: &str,
        code: &str,
        nsec: &str,
        iv: [u8; 12],
    ) -> String {
        let aes_key = derive_login_aes_key(shared_secret, outer_state, code).unwrap();
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &aes_key).unwrap();
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(iv);
        let aad_str = format!("{outer_state}:{}", browser_pub_hex.to_ascii_lowercase());
        let aad = aead::Aad::from(aad_str.as_bytes());
        let mut buf = serde_json::to_vec(&json!({
            "v": 1,
            "state": inner_state,
            "nsec": nsec,
        }))
        .unwrap();
        key.seal_in_place_append_tag(nonce, aad, &mut buf).unwrap();
        serde_json::to_string(&json!({
            "v": 1,
            "state": outer_state,
            "pub": browser_pub_hex,
            "iv": hex::encode(iv),
            "ct": hex::encode(buf),
        }))
        .unwrap()
    }

    fn browser_ecdh_session(cli_pub_hex: &str) -> (String, Vec<u8>) {
        let rng = ring_rand::SystemRandom::new();
        let browser_priv =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap();
        let browser_pub = browser_priv.compute_public_key().unwrap();
        let browser_pub_hex = hex::encode(browser_pub.as_ref());
        let cli_pub_bytes = hex::decode(cli_pub_hex).unwrap();
        let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &cli_pub_bytes);
        let shared =
            agreement::agree_ephemeral(browser_priv, &peer_pub, |m| m.to_vec()).unwrap();
        (browser_pub_hex, shared)
    }

    #[test]
    fn login_auth_url_contains_ephemeral_pub_and_never_exposes_code() {
        let (_listener, ch, _priv) = prepare_login_challenge(DEFAULT_LOGIN_ORIGIN).unwrap();
        assert_eq!(ch.state.len(), 32);
        assert_eq!(ch.code.len(), 6);
        assert_eq!(ch.code_display.len(), 7);
        assert_eq!(&ch.code_display[3..4], "-");
        assert!(ch
            .code
            .bytes()
            .all(|b| CONFIRM_CODE_ALPHABET.contains(&b)));
        assert_eq!(ch.cli_pub_hex.len(), 130);
        assert!(ch.cli_pub_hex.starts_with("04"));

        let expected_prefix = format!(
            "https://nostrface.co/cli-auth#port={}&state={}&pub={}",
            ch.port, ch.state, ch.cli_pub_hex
        );
        assert_eq!(ch.auth_url, expected_prefix);
        assert!(!ch.auth_url.contains("code="));
        assert!(!ch.auth_url.contains(&ch.code));
        assert!(!ch.auth_url.contains(&ch.code_display));
    }

    #[test]
    fn loopback_login_callback_encrypted_pna_retry_and_plaintext_rejection() {
        let dir = fresh_temp_dir("loopback-enc");
        let target = dir.join("nkey");
        let (listener, ch, cli_priv) = prepare_login_challenge(DEFAULT_LOGIN_ORIGIN).unwrap();
        let port = ch.port;
        let state = ch.state.clone();
        let code = ch.code.clone();
        let cli_pub_hex = ch.cli_pub_hex.clone();
        let (_sk, nsec, npub) = key_for_byte(0x42);

        let target_clone = target.clone();
        let state_clone = state.clone();
        let code_clone = code.clone();
        let server = std::thread::spawn(move || {
            serve_login_callback(
                listener,
                cli_priv,
                &state_clone,
                &code_clone,
                DEFAULT_LOGIN_ORIGIN,
                &target_clone,
                Duration::from_secs(10),
            )
        });

        // 1. PNA OPTIONS preflight -> 204 + PNA header (does not count as failed attempt)
        let preflight = send_raw_http(
            port,
            &format!(
                "OPTIONS /callback HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: https://nostrface.co\r\n\
                 Access-Control-Request-Method: POST\r\n\
                 Access-Control-Request-Private-Network: true\r\n\
                 \r\n"
            ),
        );
        assert!(
            preflight.starts_with("HTTP/1.1 204 No Content\r\n"),
            "resp: {preflight}"
        );
        assert!(
            preflight.contains("Access-Control-Allow-Origin: https://nostrface.co\r\n"),
            "resp: {preflight}"
        );
        assert!(
            preflight.contains("Access-Control-Allow-Private-Network: true\r\n"),
            "resp: {preflight}"
        );
        assert!(preflight.contains("Vary: Origin\r\n"), "resp: {preflight}");

        // 2. Bad Origin -> 403 without ACAO header
        let bad_origin = post_json_http(
            port,
            "https://evil.example.com",
            &json!({"state": state, "nsec": nsec}).to_string(),
        );
        assert!(
            bad_origin.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "resp: {bad_origin}"
        );
        assert!(
            !bad_origin.contains("Access-Control-Allow-Origin"),
            "must not emit ACAO for rejected origin: {bad_origin}"
        );
        assert!(!target.exists());

        // 3. Plaintext {state, nsec} payload is rejected (attempt 1 of 3)
        let plaintext_resp = post_json_http(
            port,
            "https://nostrface.co",
            &json!({"state": state, "nsec": nsec}).to_string(),
        );
        assert!(
            plaintext_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "plaintext must be rejected: {plaintext_resp}"
        );
        assert!(!target.exists());

        // 4. Encrypted payload with WRONG code -> 403 (attempt 2 of 3), caches browserPub
        let (browser_pub_hex, shared_secret) = browser_ecdh_session(&cli_pub_hex);
        let wrong_code = if code == "AAAAAA" { "BBBBBB" } else { "AAAAAA" };
        let wrong_code_body = encrypt_callback_envelope(
            &browser_pub_hex,
            &shared_secret,
            &state,
            &state,
            wrong_code,
            &nsec,
            [0x01; 12],
        );
        let wrong_code_resp = post_json_http(port, "https://nostrface.co", &wrong_code_body);
        assert!(
            wrong_code_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "wrong code must fail with 403: {wrong_code_resp}"
        );
        assert!(!target.exists());

        // 5. Retry with SAME browserPub and CORRECT code -> 200 OK & saves canonical nsec (0600)
        let ok_body = encrypt_callback_envelope(
            &browser_pub_hex,
            &shared_secret,
            &state,
            &state,
            &code,
            &nsec,
            [0x02; 12],
        );
        let ok_resp = post_json_http(port, "https://nostrface.co", &ok_body);
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp: {ok_resp}");
        assert!(
            ok_resp.contains("Access-Control-Allow-Origin: https://nostrface.co\r\n"),
            "resp: {ok_resp}"
        );
        let (_, json_part) = ok_resp.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_part).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["npub"], npub);

        let key = server.join().unwrap().unwrap();
        assert_eq!(key.npub, npub);
        assert_eq!(key.nsec, nsec);
        assert_eq!(fs::read_to_string(&target).unwrap(), format!("{nsec}\n"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_login_three_wrong_codes_closes_session() {
        let dir = fresh_temp_dir("loopback-lockout");
        let target = dir.join("nkey");
        let (listener, ch, cli_priv) = prepare_login_challenge(DEFAULT_LOGIN_ORIGIN).unwrap();
        let port = ch.port;
        let state = ch.state.clone();
        let code = ch.code.clone();
        let cli_pub_hex = ch.cli_pub_hex.clone();
        let (_sk, nsec, _npub) = key_for_byte(0x43);

        let target_clone = target.clone();
        let state_clone = state.clone();
        let code_clone = code.clone();
        let server = std::thread::spawn(move || {
            serve_login_callback(
                listener,
                cli_priv,
                &state_clone,
                &code_clone,
                DEFAULT_LOGIN_ORIGIN,
                &target_clone,
                Duration::from_secs(10),
            )
        });

        let (browser_pub_hex, shared_secret) = browser_ecdh_session(&cli_pub_hex);
        let wrong_code = if code == "AAAAAA" { "BBBBBB" } else { "AAAAAA" };

        for attempt in 1u8..=3u8 {
            let body = encrypt_callback_envelope(
                &browser_pub_hex,
                &shared_secret,
                &state,
                &state,
                wrong_code,
                &nsec,
                [attempt; 12],
            );
            let resp = post_json_http(port, "https://nostrface.co", &body);
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "attempt {attempt} resp: {resp}"
            );
            if attempt == 3 {
                assert!(
                    resp.contains("too many failed attempts; session closed"),
                    "attempt 3 must signal session closed: {resp}"
                );
            }
        }

        let err = server.join().unwrap().unwrap_err();
        assert!(
            err.contains("too many failed attempts; session closed"),
            "server err: {err}"
        );
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn origin_validation_accepts_known_and_loopback_only() {
        assert_eq!(
            normalize_login_origin(None).unwrap(),
            "https://nostrface.co"
        );
        assert_eq!(
            normalize_login_origin(Some("https://nostrface.cx/")).unwrap(),
            "https://nostrface.cx"
        );
        assert_eq!(
            normalize_login_origin(Some("http://127.0.0.1:4173/")).unwrap(),
            "http://127.0.0.1:4173"
        );
        assert_eq!(
            normalize_login_origin(Some("http://localhost:3000")).unwrap(),
            "http://localhost:3000"
        );
        assert!(normalize_login_origin(Some("http://evil.com")).is_err());
        assert!(normalize_login_origin(Some("https://nostrface.co/path")).is_err());
        assert!(normalize_login_origin(Some("javascript:alert(1)")).is_err());

        assert!(is_allowed_callback_origin(
            "https://nostrface.co",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(is_allowed_callback_origin(
            "https://nostrface.cx",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(is_allowed_callback_origin(
            "https://nostrface.codeberg.page",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(is_allowed_callback_origin(
            "http://127.0.0.1:5173",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(is_allowed_callback_origin(
            "http://localhost:3000",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(is_allowed_callback_origin(
            "https://custom.example",
            "https://custom.example"
        ));

        assert!(!is_allowed_callback_origin(
            "https://nostrface.co.evil.com",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(!is_allowed_callback_origin(
            "http://localhost.evil.com",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(!is_allowed_callback_origin(
            "https://nostrface.co/",
            DEFAULT_LOGIN_ORIGIN
        ));
        assert!(!is_allowed_callback_origin("null", DEFAULT_LOGIN_ORIGIN));
    }

    #[test]
    fn identity_key_path_prefers_nkey_then_legacy_then_creates_nkey() {
        let dir = fresh_temp_dir("identity-path");
        let nkey = dir.join("nkey");
        let legacy = dir.join("publisher.key");

        // Neither exists -> new key path is nkey
        assert_eq!(resolve_default_identity_key_path_in(&nkey, &legacy), nkey);

        // Only legacy exists -> falls back to legacy
        fs::write(&legacy, "dummy").unwrap();
        assert_eq!(resolve_default_identity_key_path_in(&nkey, &legacy), legacy);

        // Both exist -> nkey wins
        fs::write(&nkey, "dummy").unwrap();
        assert_eq!(resolve_default_identity_key_path_in(&nkey, &legacy), nkey);

        let _ = fs::remove_dir_all(&dir);
    }
}
