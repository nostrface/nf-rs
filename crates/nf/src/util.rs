//! Shared CLI plumbing — parity of the helpers in apps/cli/src/cli.ts
//! (parseByteRate, engineOptions, seedPolicy, durationFlag, trustedAuthors,
//! envRelays/envNsec) plus pledge.ts parseDiskSize/fmtSize and
//! server/relay/src/scrape.ts parseDuration.

use std::io::Write;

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