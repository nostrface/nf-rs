//! Shared CLI plumbing — parity of the helpers in apps/cli/src/cli.ts
//! (parseByteRate, engineOptions, seedPolicy, durationFlag, trustedAuthors,
//! envRelays/envNsec) plus pledge.ts parseDiskSize/fmtSize and
//! server/relay/src/scrape.ts parseDuration.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::args::{flag, flag_all, has_flag, ParsedArgs};
use crate::cli::Res;

pub const DEFAULT_CLI_RELAYS: &[&str] = &[
    "wss://relay.nostrface.co",
    "wss://relay2.nostrface.co",
    "wss://relay3.nostrface.co",
];

#[derive(Debug, Default, Clone)]
pub struct EngineOptions {
    pub dht: bool,
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub torrent_port: Option<u32>,
    pub max_conns: Option<u32>,
}

#[derive(Debug, Default, Clone)]
pub struct SeedPolicy {
    pub ratio: Option<f64>,
    pub time_ms: Option<u64>,
}

pub fn env_relays() -> Vec<String> {
    let raw = std::env::var("NF_RELAYS")
        .ok()
        .or_else(|| std::env::var("OW_RELAYS").ok());
    match raw {
        None => DEFAULT_CLI_RELAYS.iter().map(|s| s.to_string()).collect(),
        Some(raw) => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

pub fn env_nsec() -> Option<String> {
    std::env::var("NF_NSEC")
        .ok()
        .or_else(|| std::env::var("OW_NSEC").ok())
}

pub fn trusted_authors(args: &ParsedArgs) -> Vec<String> {
    let mut out = flag_all(args, "author");
    let raw = std::env::var("NF_TRUSTED_AUTHORS")
        .ok()
        .or_else(|| std::env::var("OW_TRUSTED_AUTHORS").ok())
        .unwrap_or_default();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn duration_flag(args: &ParsedArgs, name: &str) -> Res<Option<u64>> {
    let v = match flag(args, name) {
        None => return Ok(None),
        Some(v) => v,
    };
    if v == "true" {
        return Err(format!("--{name} needs a value (e.g. 30s, 15m, 1h)").into());
    }
    Ok(Some(parse_duration(&v)?))
}

/// --seed / --seed-ratio N / --seed-time D → policy (None = no seeding).
pub fn seed_policy(args: &ParsedArgs, always: bool) -> Res<Option<SeedPolicy>> {
    let ratio_flag = flag(args, "seed-ratio");
    let time_ms = duration_flag(args, "seed-time")?;
    if !always && !has_flag(args, "seed") && ratio_flag.is_none() && time_ms.is_none() {
        return Ok(None);
    }
    let mut policy = SeedPolicy::default();
    if let Some(r) = ratio_flag {
        let parsed = r.trim().parse::<f64>().map_err(|_| "--seed-ratio must be a positive number".to_string())?;
        if !parsed.is_finite() || parsed <= 0.0 {
            return Err("--seed-ratio must be a positive number".into());
        }
        policy.ratio = Some(parsed);
    }
    policy.time_ms = time_ms;
    Ok(Some(policy))
}

/// parseByteRate (cli.ts:115–135): `^(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib)?(?:/s)?$` case-insensitive.
/// 1024-based multipliers, default unit `b` (×1), result is bytes per second.
pub fn parse_byte_rate(raw: &str, flag_name: &str) -> Res<u64> {
    let trimmed = raw.trim();
    let (num, unit) = match parse_size_core(trimmed, &["b", "k", "kb", "kib", "m", "mb", "mib", "g", "gb", "gib"], true) {
        Some(v) => v,
        None => {
            return Err(format!(
                "--{flag_name} invalid rate \"{raw}\" (e.g. 500K, 10M, 10MB/s)"
            )
            .into())
        }
    };
    let mult = match unit.as_str() {
        "k" | "kb" | "kib" => 1024f64,
        "m" | "mb" | "mib" => 1024f64 * 1024f64,
        "g" | "gb" | "gib" => 1024f64 * 1024f64 * 1024f64,
        _ => 1f64,
    };
    let bytes = (num * mult).round() as u64;
    if bytes == 0 {
        return Err(format!("--{flag_name} must be a positive byte rate").into());
    }
    Ok(bytes)
}

/// parseDiskSize (pledge.ts:90–108): same shape as parseByteRate plus `t` units,
/// default unit `g` (GiB), no `/s` suffix, 0 allowed.
pub fn parse_disk_size(raw: &str) -> Res<u64> {
    let trimmed = raw.trim();
    let (num, unit) = match parse_size_core(
        trimmed,
        &["b", "k", "kb", "kib", "m", "mb", "mib", "g", "gb", "gib", "t", "tb", "tib"],
        false,
    ) {
        Some(v) => v,
        None => {
            return Err(format!(
                "invalid disk size \"{raw}\" (e.g. 20G, 50GB, 500G, 1T)"
            )
            .into())
        }
    };
    let mult = match unit.as_str() {
        "b" => 1f64,
        "k" | "kb" | "kib" => 1024f64,
        "m" | "mb" | "mib" => 1024f64 * 1024f64,
        "t" | "tb" | "tib" => 1024f64 * 1024f64 * 1024f64 * 1024f64,
        _ => 1024f64 * 1024f64 * 1024f64,
    };
    let bytes = (num * mult).round();
    if !bytes.is_finite() || bytes < 0.0 {
        return Err(format!("invalid disk size \"{raw}\"").into());
    }
    Ok(bytes as u64)
}

/// Shared `^(\d+(?:\.\d+)?)\s*(unit)?$` scanner (optionally with `/s` suffix).
/// Returns (number, lowercase unit or "").
fn parse_size_core(s: &str, units: &[&str], allow_per_s: bool) -> Option<(f64, String)> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut int_part = String::new();
    while i < b.len() && b[i].is_ascii_digit() {
        int_part.push(b[i] as char);
        i += 1;
    }
    if int_part.is_empty() {
        return None;
    }
    let mut frac_part = String::new();
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let mut digits = String::new();
        while i < b.len() && b[i].is_ascii_digit() {
            digits.push(b[i] as char);
            i += 1;
        }
        if digits.is_empty() {
            return None;
        }
        frac_part = digits;
    }
    // optional whitespace
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    // optional unit
    let mut unit = String::new();
    let mut j = i;
    while j < b.len() && (b[j].is_ascii_alphabetic()) {
        unit.push(b[j].to_ascii_lowercase() as char);
        j += 1;
    }
    if !unit.is_empty() && !units.contains(&unit.as_str()) {
        return None;
    }
    let after_unit = j;
    // optional /s
    if allow_per_s {
        if b.len() >= after_unit + 2 && b[after_unit] == b'/' && (b[after_unit + 1] == b's' || b[after_unit + 1] == b'S') {
            i = after_unit + 2;
        } else {
            i = after_unit;
        }
    } else {
        i = after_unit;
    }
    if i != b.len() {
        return None;
    }
    let num: f64 = format!("{int_part}.{frac_part}").parse().ok()?;
    Some((num, unit))
}

/// fmtSize (pledge.ts): human-readable binary size.
pub fn fmt_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let units = ["KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = -1isize;
    loop {
        v /= 1024.0;
        i += 1;
        if !(v >= 1024.0 && (i as usize) < units.len() - 1) {
            break;
        }
    }
    if v >= 100.0 {
        format!("{:.0} {}", v, units[i as usize])
    } else {
        format!("{:.1} {}", v, units[i as usize])
    }
}

/// parseDuration (server/relay/src/scrape.ts:454): `90s`, `1h30m`, `15m`, `500ms`, `1d`, or bare seconds.
pub fn parse_duration(s: &str) -> Res<u64> {
    let str_ = s.trim().to_lowercase();
    // bare number => seconds
    let mut all_digits = !str_.is_empty();
    let mut seen_dot = false;
    for c in str_.chars() {
        if c.is_ascii_digit() {
            continue;
        }
        if c == '.' && !seen_dot {
            seen_dot = true;
            continue;
        }
        all_digits = false;
        break;
    }
    if all_digits {
        let n: f64 = str_.parse().map_err(|_| format!("invalid duration \"{s}\" (examples: 90s, 15m, 1h30m)"))?;
        return Ok((n * 1000.0).round() as u64);
    }
    let b = str_.as_bytes();
    let mut total = 0f64;
    let mut i = 0usize;
    let mut segments = 0usize;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            return Err(format!("invalid duration \"{s}\" (examples: 90s, 15m, 1h30m)").into());
        }
        let mut num = String::new();
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
            num.push(b[i] as char);
            i += 1;
        }
        // longest unit match: ms before m
        let mut unit_ms: Option<u64> = None;
        if i < b.len() && b[i] == b'm' && i + 1 < b.len() && b[i + 1] == b's' {
            unit_ms = Some(1);
            i += 2;
        } else if i < b.len() {
            match b[i] {
                b's' => {
                    unit_ms = Some(1000);
                    i += 1;
                }
                b'm' => {
                    unit_ms = Some(60_000);
                    i += 1;
                }
                b'h' => {
                    unit_ms = Some(3_600_000);
                    i += 1;
                }
                b'd' => {
                    unit_ms = Some(86_400_000);
                    i += 1;
                }
                _ => {}
            }
        }
        let Some(u) = unit_ms else {
            return Err(format!("invalid duration \"{s}\" (examples: 90s, 15m, 1h30m)").into());
        };
        let n: f64 = num
            .parse()
            .map_err(|_| format!("invalid duration \"{s}\" (examples: 90s, 15m, 1h30m)"))?;
        total += n * u as f64;
        segments += 1;
    }
    if segments == 0 || i != str_.len() {
        return Err(format!("invalid duration \"{s}\" (examples: 90s, 15m, 1h30m)").into());
    }
    Ok(total.round() as u64)
}

/// engineOptions (cli.ts:137–148): dht/upload-limit/download-limit/bt-port/max-conns.
pub fn engine_options(args: &ParsedArgs) -> Res<EngineOptions> {
    let mut opts = EngineOptions {
        dht: !has_flag(args, "no-dht"),
        ..Default::default()
    };
    if let Some(up) = flag(args, "upload-limit") {
        if up == "true" {
            return Err("--upload-limit needs a value (e.g. 5M, 10MB, 500K)".into());
        }
        opts.upload_limit = Some(parse_byte_rate(&up, "upload-limit")?);
    }
    if let Some(down) = flag(args, "download-limit") {
        if down == "true" {
            return Err("--download-limit needs a value (e.g. 20M, 50MB)".into());
        }
        opts.download_limit = Some(parse_byte_rate(&down, "download-limit")?);
    }
    if let Some(bt_port) = flag(args, "bt-port") {
        let p = bt_port
            .trim()
            .parse::<i64>()
            .map_err(|_| "--bt-port must be an integer between 1 and 65535".to_string())?;
        if p <= 0 || p > 65535 {
            return Err("--bt-port must be an integer between 1 and 65535".into());
        }
        opts.torrent_port = Some(p as u32);
    }
    if let Some(max_conns) = flag(args, "max-conns") {
        let c = max_conns
            .trim()
            .parse::<i64>()
            .map_err(|_| "--max-conns must be an integer between 1 and 500".to_string())?;
        if c < 1 || c > 500 {
            return Err("--max-conns must be an integer between 1 and 500".into());
        }
        opts.max_conns = Some(c as u32);
    }
    Ok(opts)
}

/// SHA-256 hex of a byte slice (parity of sha256_hex in packages/core).
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>()
}

/// Pretty JSON line (parity of `JSON.stringify(x, null, 2) + "\n"`).
pub fn write_json_pretty(w: &mut dyn Write, value: &Value) {
    let s = serde_json::to_string_pretty(value).expect("json serialization cannot fail");
    let _ = writeln!(w, "{s}");
}

/// Compact JSON line (parity of `JSON.stringify(x) + "\n"`).
pub fn write_json_compact(w: &mut dyn Write, value: &Value) {
    let s = serde_json::to_string(value).expect("json serialization cannot fail");
    let _ = writeln!(w, "{s}");
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn resolve_home_from_vars(
    home: Option<&str>,
    userprofile: Option<&str>,
    homedrive: Option<&str>,
    homepath: Option<&str>,
) -> Option<PathBuf> {
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(h));
    }
    if let Some(up) = userprofile.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(up));
    }
    if let (Some(d), Some(p)) = (
        homedrive.map(str::trim).filter(|s| !s.is_empty()),
        homepath.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        return Some(PathBuf::from(format!("{d}{p}")));
    }
    None
}

/// Cross-platform user home directory: checks non-empty `HOME` first (preserving
/// test overrides on all OSes), then Windows `USERPROFILE`, then `HOMEDRIVE`+`HOMEPATH`.
pub fn user_home_dir() -> Option<PathBuf> {
    resolve_home_from_vars(
        non_empty_env("HOME").as_deref(),
        non_empty_env("USERPROFILE").as_deref(),
        non_empty_env("HOMEDRIVE").as_deref(),
        non_empty_env("HOMEPATH").as_deref(),
    )
}

/// Base config directory (`$XDG_CONFIG_HOME` -> `<home>/.config` -> `%APPDATA%` -> temp fallback),
/// never falling back to CWD `"."`.
pub fn user_config_dir(home_override: Option<&str>) -> PathBuf {
    if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg);
    }
    if let Some(h) = home_override.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join(".config");
    }
    if let Some(h) = user_home_dir() {
        return h.join(".config");
    }
    if let Some(appdata) = non_empty_env("APPDATA") {
        return PathBuf::from(appdata);
    }
    std::env::temp_dir().join("nostrface-home").join(".config")
}

/// Base data directory (`$XDG_DATA_HOME` -> `<home>/.local/share` -> `%LOCALAPPDATA%` -> temp fallback),
/// never falling back to CWD `"."`.
pub fn user_data_dir(home_override: Option<&str>) -> PathBuf {
    if let Some(xdg) = non_empty_env("XDG_DATA_HOME") {
        return PathBuf::from(xdg);
    }
    if let Some(h) = home_override.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join(".local").join("share");
    }
    if let Some(h) = user_home_dir() {
        return h.join(".local").join("share");
    }
    if let Some(local) = non_empty_env("LOCALAPPDATA") {
        return PathBuf::from(local);
    }
    std::env::temp_dir()
        .join("nostrface-home")
        .join(".local")
        .join("share")
}

/// Base cache directory (`$XDG_CACHE_HOME` -> `<home>/.cache` -> `%LOCALAPPDATA%` -> temp fallback),
/// never falling back to CWD `"."`.
pub fn user_cache_dir(home_override: Option<&str>) -> PathBuf {
    if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
        return PathBuf::from(xdg);
    }
    if let Some(h) = home_override.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join(".cache");
    }
    if let Some(h) = user_home_dir() {
        return h.join(".cache");
    }
    if let Some(local) = non_empty_env("LOCALAPPDATA") {
        return PathBuf::from(local);
    }
    std::env::temp_dir().join("nostrface-home").join(".cache")
}

/// Strip Windows extended-length verbatim prefixes (`\\?\UNC\server\share\...` ->
/// `\\server\share\...` and `\\?\X:\...` -> `X:\...`) when the resulting path is
/// `< 248` characters (safe for Win32 `MAX_PATH` APIs and PowerShell cmdlets).
pub fn strip_verbatim_prefix_str(s: &str) -> Option<String> {
    if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
    {
        let candidate = format!(r"\\{rest}");
        if candidate.chars().count() < 248 {
            return Some(candidate);
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
            && rest.chars().count() < 248
        {
            return Some(rest.to_string());
        }
    }
    None
}

/// Strip Windows `\\?\` verbatim prefixes from `p` when `< 248` characters.
pub fn strip_verbatim_prefix(p: PathBuf) -> PathBuf {
    if let Some(s) = p.to_str() {
        if let Some(clean) = strip_verbatim_prefix_str(s) {
            return PathBuf::from(clean);
        }
    }
    p
}

/// Canonicalize `p` and strip Windows `\\?\` verbatim prefixes when `< 248` chars
/// so user-facing JSON output and subprocess arguments never leak `\\?\C:\...`.
pub fn clean_canonicalize<P: AsRef<Path>>(p: P) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(p.as_ref()).map(strip_verbatim_prefix)
}

/// Write a secret file (e.g. `nsec`) atomically with `0o600` permissions on Unix
/// (and `O_NOFOLLOW` to refuse symlink targets), hardening existing file mode too.
pub fn write_secret_file(path: &Path, content: &str) -> std::io::Result<()> {
    use std::fs::OpenOptions;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Rename `from` -> `to`, retrying with short exponential backoff on transient
/// Windows `PermissionDenied` / sharing violations (`ERROR_ACCESS_DENIED = 5`,
/// `ERROR_SHARING_VIOLATION = 32`) caused by Windows Defender / Search Indexer.
pub fn atomic_rename_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut delay_ms = 15u64;
    for attempt in 0..6u32 {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let transient_win_lock = cfg!(windows)
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5) | Some(32)));
                if transient_win_lock && attempt < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    delay_ms *= 2;
                    continue;
                }
                return Err(e);
            }
        }
    }
    std::fs::rename(from, to)
}

/// Format an actionable link/hardlink error, specifically guiding Windows users
/// when cross-drive staging (`ERROR_NOT_SAME_DEVICE = 17`) fails without Developer Mode.
pub fn format_cross_drive_link_error(src: &Path, dst: &Path, err: &std::io::Error) -> String {
    if err.raw_os_error() == Some(17) {
        format!(
            "cannot stage {} -> {} across different drives ({err}): \
             enable Windows Developer Mode (Settings -> System -> For developers) \
             for cross-drive symlinks, or pass --staging-dir on the same drive",
            src.display(),
            dst.display()
        )
    } else {
        format!("{}: {err}", dst.display())
    }
}

#[cfg(test)]
mod win_compat_tests {
    use super::*;

    #[test]
    fn strip_verbatim_prefix_handles_drive_unc_and_long_paths() {
        assert_eq!(
            strip_verbatim_prefix_str(r"\\?\C:\Users\alice\bin\nf.exe").as_deref(),
            Some(r"C:\Users\alice\bin\nf.exe")
        );
        assert_eq!(
            strip_verbatim_prefix_str(r"\\?\UNC\fileserver\weights\model.gguf").as_deref(),
            Some(r"\\fileserver\weights\model.gguf")
        );
        assert!(strip_verbatim_prefix_str("/Users/alice/bin/nf").is_none());

        let long_path = format!(r"\\?\C:\{}", "a".repeat(260));
        assert!(
            strip_verbatim_prefix_str(&long_path).is_none(),
            ">= 248 char paths must retain \\\\?\\ prefix"
        );
    }

    #[test]
    fn cross_drive_error_17_gives_developer_mode_and_staging_dir_guidance() {
        let err = std::io::Error::from_raw_os_error(17);
        let msg = format_cross_drive_link_error(
            Path::new(r"D:\models\qwen.gguf"),
            Path::new(r"C:\staging\abc\qwen.gguf"),
            &err,
        );
        assert!(msg.contains("Windows Developer Mode"), "{msg}");
        assert!(msg.contains("--staging-dir"), "{msg}");
    }

    #[test]
    fn atomic_rename_retry_replaces_existing_file() {
        let dir = std::env::temp_dir().join(format!("nf-util-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("part.tmp");
        let dst = dir.join("final.bin");
        std::fs::write(&src, b"new-bytes").unwrap();
        std::fs::write(&dst, b"old-bytes").unwrap();
        atomic_rename_retry(&src, &dst).unwrap();
        assert!(!src.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-bytes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_home_priority_and_windows_fallbacks() {
        assert_eq!(
            resolve_home_from_vars(
                Some("/custom/home"),
                Some(r"C:\Users\alice"),
                Some("C:"),
                Some(r"\Users\alice"),
            ),
            Some(PathBuf::from("/custom/home"))
        );
        assert_eq!(
            resolve_home_from_vars(
                Some("  "),
                Some(r"C:\Users\alice"),
                Some("C:"),
                Some(r"\Users\other"),
            ),
            Some(PathBuf::from(r"C:\Users\alice"))
        );
        assert_eq!(
            resolve_home_from_vars(None, None, Some("D:"), Some(r"\Users\svc")),
            Some(PathBuf::from(r"D:\Users\svc"))
        );
        assert_eq!(resolve_home_from_vars(None, Some(""), Some("C:"), None), None);
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_enforces_0600_mode_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("nf-util-secret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("nkey");
        write_secret_file(&key_path, "nsec1testsecret\n").unwrap();
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret key file must have 0o600 permissions");

        // Rewriting an existing looser-mode file must also tighten permissions to 0o600.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&key_path, "nsec1updated\n").unwrap();
        let mode2 = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o600);

        // Symlink target must be rejected via O_NOFOLLOW.
        let target = dir.join("victim");
        std::fs::write(&target, b"untouched").unwrap();
        let link = dir.join("nkey-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_secret_file(&link, "nsec1evil\n").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");

        let _ = std::fs::remove_dir_all(&dir);
    }
}