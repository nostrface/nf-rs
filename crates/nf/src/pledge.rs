//! `nf pledge` — parity of apps/cli/src/pledge.ts (origin/main aa0eaf6).
//! Dry-run/uninstall/config persistence are fully offline; the real pull +
//! cross-seed handoff degrades like the TS code when the engine is
//! unavailable. The stats body is fetched via an injected function in tests
//! (`stats_fetch`) so no public network is ever contacted.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::cli::{Res, DownloadInput};
use crate::cross_seed::{cross_seed_launch, CrossSeedInput};
use crate::relay::RelayTransport;
use crate::util::{env_relays, fmt_size, write_json_pretty};

pub const DEFAULT_STATS_URL: &str = "https://nostrface.co/api/stats.json";
pub const DEFAULT_CATALOG_INDEX_URL: &str = "https://nostrface.co/api/catalog-index.json";
pub const DEFAULT_DISK_BUDGET_BYTES: u64 = 50 * 1024 * 1024 * 1024; // 50 GiB
pub const DEFAULT_UPLOAD_LIMIT_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB/s
pub const DEFAULT_BT_PORT: u32 = 51413;
pub const DEFAULT_MAX_CONNS: u32 = 40;
/// pickPledgeModels skips tiny stubs (< 50 MiB) — pledge.ts:196.
pub const MIN_ARCHIVE_SIZE_BYTES: u64 = 50 * 1024 * 1024;

pub struct PledgeInput<'a> {
    pub disk_budget_bytes: Option<u64>,
    pub upload_limit_bytes: Option<u64>,
    pub download_limit_bytes: Option<u64>,
    pub dir: Option<String>,
    pub bt_port: Option<u32>,
    pub max_conns: Option<u32>,
    pub relays: Vec<String>,
    pub stats_url: Option<String>,
    pub yes: bool,
    pub reconfigure: bool,
    pub dry_run: bool,
    pub startup: Option<bool>,
    pub include_cross_seed: Option<bool>,
    pub uninstall: bool,
    pub config_path: Option<String>,
    /// injected HOME override for offline tests (autostart/uninstall paths)
    pub home: Option<String>,
    /// injected stats fetcher for offline tests
    pub stats_fetch: Option<&'a dyn Fn(&str) -> Result<Value, String>>,
}

/// PledgeConfig — persisted as `$XDG_CONFIG_HOME|~/.config/nostrface/seeder.json`
/// with exactly these keys (pledge.ts:52-62).
#[derive(Debug, Clone)]
pub struct PledgeConfig {
    pub disk_budget_bytes: u64,
    pub upload_limit_bytes: u64,
    pub download_limit_bytes: Option<u64>,
    pub dir: String,
    pub bt_port: u32,
    pub max_conns: u32,
    pub include_cross_seed: bool,
    pub auto_start: bool,
    pub relays: Vec<String>,
}

/// StatsArchiveEntry — one archives[]/topArchives[] entry (pledge.ts:64-74).
#[derive(Debug, Clone)]
pub struct StatsArchiveEntry {
    pub model_id: String,
    pub title: Option<String>,
    pub model_type: Option<String>,
    pub info_hash_hex: String,
    pub total_size: u64,
    pub seeders: i64,
    pub leechers: i64,
    pub hashes_published: Option<bool>,
    pub revision: Option<String>,
}

pub fn default_config_path(home: Option<&str>) -> PathBuf {
    crate::util::user_config_dir(home)
        .join("nostrface")
        .join("seeder.json")
}

pub fn default_data_dir(home: Option<&str>) -> PathBuf {
    // pledge.ts:129-133: inside the official Docker image /data is the mounted
    // volume and HOME is /home/node; the data-marker path is injected so the
    // check is offline-testable.
    default_pledge_dir_with(home, Path::new("/data"))
}

pub fn default_pledge_dir_with(home: Option<&str>, data_marker: &Path) -> PathBuf {
    if data_marker.exists() && std::env::var("HOME").ok().as_deref() == Some("/home/node") {
        return data_marker.join("models");
    }
    data_home(home).join("nostrface").join("seeded")
}

fn home_home(home: Option<&str>) -> PathBuf {
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(h);
    }
    crate::util::user_home_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("nostrface-home"))
}

fn data_home(home: Option<&str>) -> PathBuf {
    crate::util::user_data_dir(home)
}

pub fn dir_usage_bytes(dir: &str) -> u64 {
    let mut total = 0u64;
    let path = Path::new(dir);
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            total += meta.len();
        } else if meta.is_dir() {
            total += dir_size_bytes(&entry.path());
        }
    }
    total
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            total += dir_size_bytes(&entry.path());
        } else {
            total += meta.len();
        }
    }
    total
}

const PARTIAL_SUFFIXES: [&str; 4] = [".part", ".tmp", ".incomplete", ".downloading"];

fn is_partial_file(name: &str) -> bool {
    let low = name.to_lowercase();
    PARTIAL_SUFFIXES.iter().any(|s| low.ends_with(s))
}

/// Parity of pledge.ts:173-196 (isCompletedModelFolder): at least one
/// completed file in the tree and zero partial (.part/.tmp/.incomplete/
/// .downloading) files; unreadable subtrees are ignored, symlinks skipped.
pub fn is_completed_model_folder(dir: &Path) -> bool {
    let mut has_file = false;
    fn walk(d: &Path, has_file: &mut bool) -> bool {
        let ents = match std::fs::read_dir(d) {
            Ok(e) => e,
            Err(_) => return true, // unreadable dir treated as clean (pledge.ts:180)
        };
        for ent in ents.flatten() {
            let path = ent.path();
            let ft = match ent.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if !walk(&path, has_file) {
                    return false;
                }
            } else if ft.is_file() {
                let name = ent.file_name().to_string_lossy().to_string();
                if is_partial_file(&name) {
                    return false;
                }
                *has_file = true;
            }
        }
        true
    }
    walk(dir, &mut has_file) && has_file
}

/// Parity of pledge.ts:199-221 (removePartialFiles): delete orphaned
/// partial files after a failed pull; returns the number of partial files
/// removed (counted even when the unlink itself fails, pledge.ts:215).
pub fn remove_partial_files(dir: &Path) -> u64 {
    if !dir.exists() {
        return 0;
    }
    let mut removed = 0u64;
    fn walk(d: &Path, removed: &mut u64) {
        let ents = match std::fs::read_dir(d) {
            Ok(e) => e,
            Err(_) => return,
        };
        for ent in ents.flatten() {
            let path = ent.path();
            let ft = match ent.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                walk(&path, removed);
            } else if ft.is_file() {
                let name = ent.file_name().to_string_lossy().to_string();
                if is_partial_file(&name) {
                    let _ = std::fs::remove_file(&path);
                    *removed += 1; // counted even if unlink fails (pledge.ts:215)
                }
            }
        }
    }
    walk(dir, &mut removed);
    removed
}

/// safeModelFolder (pledge.ts:81): sanitize a model id into a folder name.
pub fn sanitize_model_folder(model_id: &str) -> String {
    let mut out = String::new();
    for c in model_id.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "model".to_string()
    } else {
        trimmed
    }
}

/// safeModelFolder check used for filtering (no path traversal).
pub fn safe_model_folder(s: &str) -> bool {
    if s.is_empty() || s == "." || s == ".." {
        return false;
    }
    if s.contains('/') || s.contains('\\') {
        return false;
    }
    if s.chars().any(|c| c.is_control()) {
        return false;
    }
    true
}

pub fn parse_disk_size(raw: &str) -> Res<u64> {
    crate::util::parse_disk_size(raw)
}

/// freeDiskBytes (pledge.ts:165-176): resolve to the nearest existing
/// ancestor of `dir`, then statfs and return bavail*bsize in bytes.
pub fn free_disk_bytes(dir: &str) -> Option<u64> {
    let mut probe = PathBuf::from(dir);
    loop {
        if probe.exists() {
            return statfs_free_bytes(&probe);
        }
        if !probe.pop() {
            return None;
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn statfs_free_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    #[cfg(target_os = "macos")]
    {
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c.as_ptr(), &mut buf) };
        if rc == 0 {
            Some((buf.f_bavail as u64).saturating_mul(buf.f_bsize as u64))
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut buf) };
        if rc == 0 {
            Some((buf.f_bavail as u64).saturating_mul(buf.f_frsize as u64))
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn statfs_free_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail: u64 = 0;
    let rc = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        Some(free_avail)
    } else {
        None
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn statfs_free_bytes(_path: &Path) -> Option<u64> {
    None
}

/// suggestedDisk (pledge.ts): 50 GiB default, capped to ~40% of free space
/// (floor 5 GiB, whole GiB) when free < 120 GiB.
pub fn suggested_disk_budget(free_bytes: Option<u64>) -> u64 {
    match free_bytes {
        Some(free) if free < 120 * 1024 * 1024 * 1024 => {
            // TS pledge.ts:510-513: Math.max(5GiB, Math.floor(free*0.4 / GiB) * GiB)
            let gib = ((free as f64) * 0.4 / (1024f64 * 1024f64 * 1024f64)).floor() as u64;
            (gib * (1024 * 1024 * 1024)).max(5 * 1024 * 1024 * 1024)
        }
        _ => DEFAULT_DISK_BUDGET_BYTES,
    }
}

/// Rehydrate a compact v2 `/catalog-index.json` payload into canonical archive
/// JSON objects matching the legacy `/stats.json` `archives[]` schema.
pub fn rehydrate_compact_catalog_value(body: &Value) -> Option<Vec<Value>> {
    if body.get("v").and_then(|v| v.as_u64()) != Some(2) {
        return None;
    }
    let rows = body.get("rows").and_then(|v| v.as_array())?;
    let pubkeys: Vec<&str> = body
        .get("pubkeys")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().map(|p| p.as_str().unwrap_or("")).collect())
        .unwrap_or_default();

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(r) = row.as_array() else { continue };
        if r.len() < 25 {
            continue;
        }
        let Some(model_id) = r[0].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(info_hash_hex) = r[3].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let title = r[1].as_str().filter(|s| !s.is_empty()).unwrap_or(model_id);
        let typ = if r[2].as_i64() == Some(1) { "dataset" } else { "model" };
        let upstream = if r[14].as_i64() == Some(0) {
            if typ == "dataset" {
                Value::String(format!("https://huggingface.co/datasets/{model_id}"))
            } else {
                Value::String(format!("https://huggingface.co/{model_id}"))
            }
        } else {
            r[14].clone()
        };
        let pubkey = r[15]
            .as_i64()
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| pubkeys.get(i).copied())
            .filter(|s| !s.is_empty());
        let health_pubkey = r[23]
            .as_i64()
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| pubkeys.get(i).copied())
            .filter(|s| !s.is_empty());
        let formats = if r[7].is_array() { r[7].clone() } else { json!([]) };
        let mut obj = serde_json::Map::new();
        obj.insert("modelId".into(), json!(model_id));
        obj.insert("title".into(), json!(title));
        obj.insert("type".into(), json!(typ));
        obj.insert("infoHashHex".into(), json!(info_hash_hex));
        obj.insert("infoHashV2".into(), r[4].clone());
        obj.insert("oapContentId".into(), r[5].clone());
        obj.insert("totalSize".into(), json!(r[6].as_u64().unwrap_or(0)));
        obj.insert("formats".into(), formats);
        obj.insert("license".into(), r[8].clone());
        obj.insert("architecture".into(), r[9].clone());
        obj.insert("quantization".into(), r[10].clone());
        obj.insert("params".into(), r[11].clone());
        obj.insert("baseModel".into(), r[12].clone());
        obj.insert("revision".into(), r[13].clone());
        obj.insert("upstream".into(), upstream);
        if let Some(pk) = pubkey {
            obj.insert("pubkey".into(), json!(pk));
        }
        obj.insert("hashesPublished".into(), json!(r[16].as_i64() == Some(1)));
        obj.insert("filesCount".into(), json!(r[17].as_u64().unwrap_or(0)));
        if let Some(cids) = r[18].as_array().filter(|a| !a.is_empty()) {
            obj.insert("ipfsCids".into(), Value::Array(cids.clone()));
        }
        obj.insert("seeders".into(), json!(r[19].as_i64().unwrap_or(0)));
        obj.insert("leechers".into(), json!(r[20].as_i64().unwrap_or(0)));
        obj.insert("completed".into(), r[21].clone());
        obj.insert("scrapedAt".into(), r[22].clone());
        obj.insert("healthPubkey".into(), health_pubkey.map(|s| json!(s)).unwrap_or(Value::Null));
        obj.insert("createdAt".into(), json!(r[24].as_i64().unwrap_or(0)));
        out.push(Value::Object(obj));
    }
    Some(out)
}

/// fetchStatsArchives (pledge.ts:236-251): compact v2 rows[] when present,
/// else archives[] when non-empty, else topArchives[], else [].
pub fn fetch_stats_archives(body: &Value) -> Vec<StatsArchiveEntry> {
    if let Some(rehydrated) = rehydrate_compact_catalog_value(body) {
        return rehydrated.iter().filter_map(parse_stats_entry).collect();
    }
    let arr = body
        .get("archives")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .or_else(|| body.get("topArchives").and_then(|v| v.as_array()))
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    arr.iter().filter_map(parse_stats_entry).collect()
}

fn parse_stats_entry(v: &Value) -> Option<StatsArchiveEntry> {
    let model_id = v.get("modelId").and_then(|s| s.as_str())?.trim();
    if model_id.is_empty() {
        return None;
    }
    let info_hash_hex = v.get("infoHashHex").and_then(|s| s.as_str())?.trim();
    if info_hash_hex.is_empty() {
        return None;
    }
    Some(StatsArchiveEntry {
        model_id: model_id.to_string(),
        title: v
            .get("title")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
        model_type: v
            .get("type")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
        info_hash_hex: info_hash_hex.to_string(),
        total_size: v.get("totalSize").and_then(|s| s.as_u64()).unwrap_or(0),
        seeders: v.get("seeders").and_then(|s| s.as_i64()).unwrap_or(0),
        leechers: v.get("leechers").and_then(|s| s.as_i64()).unwrap_or(0),
        hashes_published: v.get("hashesPublished").and_then(|s| s.as_bool()),
        revision: v
            .get("revision")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
    })
}

/// tierOf (pledge.ts): evaluates swarm rescue tier using effective revision seeders.
fn tier_of_seeders(seeders: i64, leechers: i64) -> u8 {
    if (1..=2).contains(&seeders) {
        0 // active endangered swarm (highest rescue priority)
    } else if seeders == 0 && leechers >= 2 {
        1 // dead swarm with active waiting leechers
    } else if seeders == 0 {
        2 // webseed-only archive awaiting first P2P seeder
    } else if seeders <= 5 {
        3 // vulnerable swarm
    } else {
        4
    }
}

fn rev_group_of(a: &StatsArchiveEntry) -> String {
    let kind = if a.model_type.as_deref() == Some("dataset") {
        "dataset"
    } else {
        "model"
    };
    let id = a.model_id.trim().to_ascii_lowercase();
    let rev = a
        .revision
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !rev.is_empty() && rev != "main" && rev != "master" {
        format!("{kind}:{id}@{rev}")
    } else {
        format!("{kind}:{id}#{}", a.info_hash_hex.trim().to_ascii_lowercase())
    }
}

/// pickPledgeModels (pledge.ts): filter, dedupe by `(type, modelId, revision)`
/// using max revision seeders (avoiding false-rare rescue when a sibling packing
/// of the same commit already has healthy seeders), tier-sort, and greedily pick.
pub fn pick_pledge_models(
    archives: &[StatsArchiveEntry],
    budget_bytes: u64,
    already_seeded_ids: &[String],
) -> (Vec<StatsArchiveEntry>, u64) {
    if budget_bytes == 0 {
        return (Vec::new(), 0);
    }
    let mut revision_seeders: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    let mut seeded_revisions: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for a in archives {
        if a.model_id.is_empty() || a.info_hash_hex.is_empty() {
            continue;
        }
        let rev_key = rev_group_of(a);
        let s = a.seeders.max(0);
        let entry = revision_seeders.entry(rev_key.clone()).or_insert(0);
        if s > *entry {
            *entry = s;
        }
        let mid_lower = a.model_id.to_ascii_lowercase();
        let hash_lower = a.info_hash_hex.to_ascii_lowercase();
        if already_seeded_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&mid_lower) || id.eq_ignore_ascii_case(&hash_lower))
        {
            seeded_revisions.insert(rev_key);
        }
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut best_by_rev: Vec<(String, StatsArchiveEntry)> = Vec::new();
    for a in archives {
        if a.model_id.is_empty() || a.info_hash_hex.is_empty() {
            continue;
        }
        if a.hashes_published == Some(false) {
            continue;
        }
        if a.total_size < MIN_ARCHIVE_SIZE_BYTES {
            continue; // skip tiny stubs (< 50 MiB)
        }
        if a.total_size > budget_bytes {
            continue;
        }
        let key = a.info_hash_hex.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            continue;
        }
        let rev_key = rev_group_of(a);
        let mid_lower = a.model_id.to_ascii_lowercase();
        if seeded_revisions.contains(&rev_key)
            || already_seeded_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&mid_lower) || id.eq_ignore_ascii_case(&key))
        {
            continue;
        }
        if let Some(pos) = best_by_rev.iter().position(|(rk, _)| *rk == rev_key) {
            if a.seeders > best_by_rev[pos].1.seeders {
                best_by_rev[pos].1 = a.clone();
            }
        } else {
            best_by_rev.push((rev_key, a.clone()));
        }
    }
    let mut eligible: Vec<StatsArchiveEntry> = best_by_rev.into_iter().map(|(_, a)| a).collect();
    let eff_seeders = |a: &StatsArchiveEntry| -> i64 {
        revision_seeders
            .get(&rev_group_of(a))
            .copied()
            .unwrap_or(a.seeders)
            .max(a.seeders)
    };
    eligible.sort_by(|a, b| {
        let (sa, sb) = (eff_seeders(a), eff_seeders(b));
        let (ta, tb) = (tier_of_seeders(sa, a.leechers), tier_of_seeders(sb, b.leechers));
        ta.cmp(&tb)
            .then_with(|| b.leechers.cmp(&a.leechers))
            .then_with(|| sa.cmp(&sb))
            .then_with(|| a.total_size.cmp(&b.total_size))
    });
    let mut picked: Vec<StatsArchiveEntry> = Vec::new();
    let mut used: u64 = 0;
    for a in eligible {
        if used + a.total_size <= budget_bytes {
            used += a.total_size;
            picked.push(a);
        }
    }
    (picked, used)
}

/// PledgeConfig persisted-file JSON — exactly the TS PledgeConfig keys.
pub fn config_json(cfg: &PledgeConfig) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("diskBudgetBytes".into(), json!(cfg.disk_budget_bytes));
    m.insert("uploadLimitBytes".into(), json!(cfg.upload_limit_bytes));
    if let Some(d) = cfg.download_limit_bytes {
        m.insert("downloadLimitBytes".into(), json!(d));
    }
    m.insert("dir".into(), json!(cfg.dir));
    m.insert("btPort".into(), json!(cfg.bt_port));
    m.insert("maxConns".into(), json!(cfg.max_conns));
    m.insert("includeCrossSeed".into(), json!(cfg.include_cross_seed));
    m.insert("autoStart".into(), json!(cfg.auto_start));
    m.insert("relays".into(), json!(cfg.relays));
    Value::Object(m)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// installAutostart args (pledge.ts:281-296): re-invoke the binary with
/// byte-denominated disk/upload limits.
pub fn autostart_args(cfg: &PledgeConfig) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "pledge".into(),
        "--yes".into(),
        "--no-startup".into(),
        "--dir".into(),
        cfg.dir.clone(),
        "--disk".into(),
        format!("{}B", cfg.disk_budget_bytes),
        "--upload-limit".into(),
        format!("{}B", cfg.upload_limit_bytes),
        "--bt-port".into(),
        cfg.bt_port.to_string(),
        "--max-conns".into(),
        cfg.max_conns.to_string(),
    ];
    if !cfg.include_cross_seed {
        args.push("--no-cross-seed".into());
    }
    args
}

/// macOS LaunchAgent plist (pledge.ts:300-322): co.nostrface.seeder,
/// RunAtLoad/KeepAlive, LowPriorityIO, Nice 15.
pub fn launch_agent_plist(args: &[String], log_path: &str, path_env: &str) -> String {
    let mut lines = vec![
        r#"<?xml version="1.0" encoding="UTF-8"?>"#.to_string(),
        r#"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#.to_string(),
        "<plist version=\"1.0\">".to_string(),
        "<dict>".to_string(),
        "  <key>Label</key><string>co.nostrface.seeder</string>".to_string(),
        "  <key>ProgramArguments</key>".to_string(),
        "  <array>".to_string(),
    ];
    for a in args {
        lines.push(format!("    <string>{}</string>", xml_escape(a)));
    }
    lines.extend([
        "  </array>".to_string(),
        "  <key>EnvironmentVariables</key>".to_string(),
        "  <dict>".to_string(),
        format!("    <key>PATH</key><string>{}</string>", xml_escape(path_env)),
        "  </dict>".to_string(),
        "  <key>RunAtLoad</key><true/>".to_string(),
        "  <key>KeepAlive</key><true/>".to_string(),
        "  <key>LowPriorityIO</key><true/>".to_string(),
        "  <key>Nice</key><integer>15</integer>".to_string(),
        format!("  <key>StandardOutPath</key><string>{}</string>", xml_escape(log_path)),
        format!("  <key>StandardErrorPath</key><string>{}</string>", xml_escape(log_path)),
        "</dict>".to_string(),
        "</plist>".to_string(),
        String::new(),
    ]);
    lines.join("\n")
}

/// Escape one argument token for systemd `ExecStart=` (`systemd.syntax(7)`).
/// Strips `\r`, `\n`, and other control characters to prevent directive injection,
/// and escapes `\`, `"`, and `$` inside double-quoted tokens.
fn escape_systemd_exec_arg(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    let needs_quotes = clean.is_empty()
        || clean
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | ';' | '&' | '|' | '`'));
    if !needs_quotes {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 4);
    out.push('"');
    for c in clean.chars() {
        match c {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Linux systemd user unit (pledge.ts:352-368): nostrface-seeder.service,
/// Restart=always, Nice=15, IOSchedulingClass=idle.
pub fn systemd_unit(args: &[String]) -> String {
    let exec_start = args
        .iter()
        .map(|a| escape_systemd_exec_arg(a))
        .collect::<Vec<String>>()
        .join(" ");
    [
        "[Unit]",
        "Description=NostrFace Autopilot Open-Weight Seeder (nf pledge)",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        &format!("ExecStart={exec_start}"),
        "Restart=always",
        "RestartSec=20",
        "Nice=15",
        "IOSchedulingClass=idle",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    .join("\n")
}

#[derive(Debug, Clone)]
pub struct StartupResult {
    pub installed: bool,
    pub platform: String,
    pub path: Option<String>,
    pub note: Option<String>,
}

impl StartupResult {
    pub fn json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("installed".into(), json!(self.installed));
        m.insert("platform".into(), json!(self.platform));
        if let Some(p) = &self.path {
            m.insert("path".into(), json!(p));
        }
        if let Some(n) = &self.note {
            m.insert("note".into(), json!(n));
        }
        Value::Object(m)
    }
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

/// launchctl bootstrap command for the user GUI domain (pledge.ts:327-328):
/// `launchctl bootstrap gui/<uid> <plist>` — extracted for offline testing.
pub fn launchctl_bootstrap_cmd(uid: u32, plist: &str) -> (String, Vec<String>) {
    (
        "launchctl".to_string(),
        vec!["bootstrap".to_string(), format!("gui/{uid}"), plist.to_string()],
    )
}

/// launchctl bootout command (pledge.ts:327, 399): best-effort before
/// bootstrap/remove.
pub fn launchctl_bootout_cmd(uid: u32) -> (String, Vec<String>) {
    (
        "launchctl".to_string(),
        vec!["bootout".to_string(), format!("gui/{uid}/co.nostrface.seeder")],
    )
}

fn run_best_effort(program: &str, args: &[String]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// systemd startup note selection (pledge.ts:367-380) — extracted for
/// offline testing; both strings match the reference exactly.
pub fn systemd_startup_note(systemctl_ok: bool) -> Option<String> {
    if systemctl_ok {
        Some(
            "For headless servers, run `loginctl enable-linger $USER` so it starts on boot without login."
                .to_string(),
        )
    } else {
        Some("Enable with: systemctl --user enable --now nostrface-seeder.service".to_string())
    }
}

/// True on platforms where `nf pledge` supports automatic user login service
/// installation (macOS LaunchAgent / Linux systemd user service; skipped on Windows).
pub fn autostart_supported_on_platform(os: &str) -> bool {
    matches!(os, "macos" | "linux")
}

fn resolve_nf_binary() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if exe.is_file() {
            return crate::util::clean_canonicalize(&exe)
                .unwrap_or_else(|_| crate::util::strip_verbatim_prefix(exe))
                .to_string_lossy()
                .to_string();
        }
    }
    let bin_name = if cfg!(windows) { "nf.exe" } else { "nf" };
    if let Some(home) = crate::util::user_home_dir() {
        let local_bin = home.join(".local").join("bin").join(bin_name);
        if local_bin.is_file() {
            return local_bin.to_string_lossy().to_string();
        }
        let cargo_bin = home.join(".cargo").join("bin").join(bin_name);
        if cargo_bin.is_file() {
            return cargo_bin.to_string_lossy().to_string();
        }
    }
    #[cfg(not(windows))]
    if Path::new("/usr/local/bin/nf").is_file() {
        return "/usr/local/bin/nf".to_string();
    }
    bin_name.to_string()
}

/// installAutostart (pledge.ts:268-390): writes the LaunchAgent/systemd unit
/// and best-effort loads it. Returns {installed, platform, path?, note?}.
pub fn install_autostart(cfg: &PledgeConfig, home: Option<&str>) -> StartupResult {
    let platform = std::env::consts::OS;
    let mut args = vec![resolve_nf_binary()];
    args.extend(autostart_args(cfg));
    let home_dir = home_home(home);
    match platform {
        "macos" => {
            let plist_dir = home_dir.join("Library").join("LaunchAgents");
            let log_dir = home_dir.join("Library").join("Logs");
            let _ = std::fs::create_dir_all(&plist_dir);
            let _ = std::fs::create_dir_all(&log_dir);
            let plist_path = plist_dir.join("co.nostrface.seeder.plist");
            let log_path = log_dir.join("nostrface-seeder.log");
            let path_env = std::env::var("PATH")
                .unwrap_or_else(|_| "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin".into());
            let plist = launch_agent_plist(&args, &log_path.to_string_lossy(), &path_env);
            if std::fs::write(&plist_path, plist).is_err() {
                return StartupResult {
                    installed: false,
                    platform: platform.to_string(),
                    path: None,
                    note: Some(format!("could not write LaunchAgent {}", plist_path.display())),
                };
            }
            let path_str = plist_path.to_string_lossy().to_string();
            // pledge.ts:327-328: best-effort bootout then bootstrap gui/<uid>
            // (the pid is NOT a launchd domain).
            let uid = current_uid();
            let (b_prog, b_args) = launchctl_bootout_cmd(uid);
            let _ = run_best_effort(&b_prog, &b_args);
            let (prog, args) = launchctl_bootstrap_cmd(uid, &path_str);
            let ok = run_best_effort(&prog, &args);
            if ok {
                StartupResult { installed: true, platform: platform.to_string(), path: Some(path_str), note: None }
            } else {
                StartupResult {
                    installed: true,
                    platform: platform.to_string(),
                    path: Some(path_str.clone()),
                    note: Some(format!("Run: launchctl load -w \"{path_str}\"")),
                }
            }
        }
        "linux" => {
            let unit_dir = home_dir.join(".config").join("systemd").join("user");
            let _ = std::fs::create_dir_all(&unit_dir);
            let unit_path = unit_dir.join("nostrface-seeder.service");
            let unit = systemd_unit(&args);
            if std::fs::write(&unit_path, unit).is_err() {
                return StartupResult {
                    installed: false,
                    platform: platform.to_string(),
                    path: None,
                    note: Some(format!("could not write systemd unit {}", unit_path.display())),
                };
            }
            let path_str = unit_path.to_string_lossy().to_string();
            // pledge.ts:366-380: best-effort daemon-reload + enable; the
            // success note carries the loginctl enable-linger hint.
            let reload_ok = run_best_effort("systemctl", &["--user".into(), "daemon-reload".into()]);
            let enable_ok = reload_ok
                && run_best_effort(
                    "systemctl",
                    &["--user".into(), "enable".into(), "nostrface-seeder.service".into()],
                );
            StartupResult {
                installed: true,
                platform: platform.to_string(),
                path: Some(path_str.clone()),
                note: systemd_startup_note(enable_ok),
            }
        }
        _ => StartupResult {
            installed: false,
            platform: platform.to_string(),
            path: None,
            note: Some(format!(
                "Automatic boot setup not supported on {platform}; run `nf pledge --yes` from your task scheduler."
            )),
        },
    }
}

/// uninstallAutostart (pledge.ts:392-417): remove LaunchAgent/systemd unit +
/// config file; returns the removed paths.
pub fn uninstall_autostart(config_path: &str, home: Option<&str>) -> Vec<String> {
    let mut removed: Vec<String> = Vec::new();
    let home_dir = home_home(home);
    let platform = std::env::consts::OS;
    if platform == "macos" {
        let plist_path = home_dir.join("Library").join("LaunchAgents").join("co.nostrface.seeder.plist");
        if plist_path.exists() {
            // pledge.ts:399-400: best-effort bootout before removing the plist
            let uid = current_uid();
            let (b_prog, b_args) = launchctl_bootout_cmd(uid);
            let _ = run_best_effort(&b_prog, &b_args);
            let _ = std::fs::remove_file(&plist_path);
            removed.push(plist_path.to_string_lossy().to_string());
        }
    } else if platform == "linux" {
        let unit_path = home_dir
            .join(".config")
            .join("systemd")
            .join("user")
            .join("nostrface-seeder.service");
        if unit_path.exists() {
            // pledge.ts:404-410: disable --now, unlink, then daemon-reload
            let _ = run_best_effort(
                "systemctl",
                &["--user".into(), "disable".into(), "--now".into(), "nostrface-seeder.service".into()],
            );
            let _ = std::fs::remove_file(&unit_path);
            let _ = run_best_effort("systemctl", &["--user".into(), "daemon-reload".into()]);
            removed.push(unit_path.to_string_lossy().to_string());
        }
    }
    if Path::new(config_path).exists() {
        let _ = std::fs::remove_file(config_path);
        removed.push(config_path.to_string());
    }
    removed
}

pub fn run_pledge(
    input: &PledgeInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let config_path = input
        .config_path
        .clone()
        .unwrap_or_else(|| default_config_path(input.home.as_deref()).to_string_lossy().to_string());

    if input.uninstall {
        let removed = uninstall_autostart(&config_path, input.home.as_deref());
        write_json_pretty(out, &json!({"ok": true, "uninstalled": true, "removed": removed}));
        return Ok(0);
    }

    // load saved config
    let saved: Option<Value> = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let saved_get = |key: &str| saved.as_ref().and_then(|v| v.get(key));

    let base_dir = input
        .dir
        .clone()
        .or_else(|| saved_get("dir").and_then(|d| d.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| default_data_dir(input.home.as_deref()).to_string_lossy().to_string());

    // statfs probe (pledge.ts:507): suggested disk is capped to ~40% of free
    // space on smaller disks; degrades to the 50 GiB default when unprobeable.
    let suggested = suggested_disk_budget(free_disk_bytes(&base_dir));
    let disk_budget_bytes = input
        .disk_budget_bytes
        .or_else(|| saved_get("diskBudgetBytes").and_then(|b| b.as_u64()))
        .unwrap_or(suggested);

    let upload_limit_bytes = input
        .upload_limit_bytes
        .or_else(|| saved_get("uploadLimitBytes").and_then(|b| b.as_u64()))
        .unwrap_or(DEFAULT_UPLOAD_LIMIT_BYTES);

    let download_limit_bytes = input
        .download_limit_bytes
        .or_else(|| saved_get("downloadLimitBytes").and_then(|b| b.as_u64()));

    let bt_port = input
        .bt_port
        .or_else(|| saved_get("btPort").and_then(|b| b.as_u64()).map(|v| v as u32))
        .unwrap_or(DEFAULT_BT_PORT);

    let max_conns = input
        .max_conns
        .or_else(|| saved_get("maxConns").and_then(|b| b.as_u64()).map(|v| v as u32))
        .unwrap_or(DEFAULT_MAX_CONNS);

    let include_cross_seed = input
        .include_cross_seed
        .or_else(|| saved_get("includeCrossSeed").and_then(|b| b.as_bool()))
        .unwrap_or(true);

    let auto_start = if !autostart_supported_on_platform(std::env::consts::OS)
        && input.startup.is_none()
    {
        false
    } else {
        input
            .startup
            .or_else(|| saved_get("autoStart").and_then(|b| b.as_bool()))
            .unwrap_or(false)
    };

    let relays = if !input.relays.is_empty() {
        input.relays.clone()
    } else {
        saved_get("relays")
            .and_then(|r| r.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_else(env_relays)
    };

    let cfg = PledgeConfig {
        disk_budget_bytes,
        upload_limit_bytes,
        download_limit_bytes,
        dir: base_dir.clone(),
        bt_port,
        max_conns,
        include_cross_seed,
        auto_start,
        relays: relays.clone(),
    };

    // local stores detected by cross-seed
    let local_stores: Vec<String> = if include_cross_seed {
        crate::cross_seed::discover_default_model_dirs()
    } else {
        Vec::new()
    };

    // Persist config unless dry-run
    if !input.dry_run {
        if let Some(parent) = Path::new(&config_path).parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&config_path, serde_json::to_string_pretty(&config_json(&cfg)).unwrap())?;
        let _ = std::fs::create_dir_all(&cfg.dir);
    }

    let startup_result = if cfg.auto_start && !input.dry_run && input.startup != Some(false) {
        Some(install_autostart(&cfg, input.home.as_deref()))
    } else {
        None
    };

    let used_bytes = dir_usage_bytes(&cfg.dir);
    let remaining_bytes = disk_budget_bytes.saturating_sub(used_bytes);

    // folders already present in cfg.dir (lowercased)
    let already_folders: Vec<String> = std::fs::read_dir(&cfg.dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    e.path().is_dir() && is_completed_model_folder(&e.path())
                })
                .filter_map(|e| Some(e.file_name().to_string_lossy().to_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    // fetch stats via injected fetcher (offline) or plain-HTTP degradation
    let resolved_stats_url = input
        .stats_url
        .clone()
        .unwrap_or_else(|| DEFAULT_STATS_URL.to_string());
    let body: Value = match input.stats_fetch {
        Some(fetch) => fetch(&resolved_stats_url).unwrap_or_default(),
        None => {
            if resolved_stats_url == DEFAULT_STATS_URL {
                default_fetch_json(DEFAULT_CATALOG_INDEX_URL)
                    .or_else(|_| default_fetch_json(DEFAULT_STATS_URL))
                    .unwrap_or_default()
            } else {
                default_fetch_json(&resolved_stats_url).unwrap_or_default()
            }
        }
    };
    let archives = fetch_stats_archives(&body);

    let mut already_ids: Vec<String> = Vec::new();
    for a in &archives {
        let folder = sanitize_model_folder(&a.model_id).to_lowercase();
        if already_folders.iter().any(|f| *f == folder) {
            already_ids.push(a.model_id.to_lowercase());
        }
    }

    let (picked, planned_bytes) = pick_pledge_models(&archives, remaining_bytes, &already_ids);

    let planned_downloads: Vec<Value> = picked
        .iter()
        .map(|a| {
            json!({
                "modelId": a.model_id,
                "size": a.total_size,
                "sizeHuman": fmt_size(a.total_size),
                "seeders": a.seeders,
                "leechers": a.leechers,
                "infoHash": a.info_hash_hex,
            })
        })
        .collect();

    if input.dry_run {
        let mut config = config_json(&cfg);
        config
            .as_object_mut()
            .unwrap()
            .insert("diskBudgetHuman".into(), json!(fmt_size(cfg.disk_budget_bytes)));
        config.as_object_mut().unwrap().insert(
            "uploadLimitHuman".into(),
            json!(format!("{}/s", fmt_size(cfg.upload_limit_bytes))),
        );
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "dryRun": true,
                "configPath": config_path,
                "config": config,
                "localStoresDetected": local_stores.len(),
                "usedBytes": used_bytes,
                "remainingBudget": remaining_bytes,
                "plannedDownloads": planned_downloads,
                "plannedBytes": planned_bytes,
            }),
        );
        return Ok(0);
    }

    // Start the unified rate-limited cross-seed daemon immediately
    // (pledge.ts:708-727): the port opens for pre-existing caches and
    // adopts each newly verified rescue model as soon as it lands instead
    // of waiting for the full batch (pledge.ts:756-760).
    let mut cs_buf: Vec<u8> = Vec::new();
    let mut cs = cross_seed_launch(
        &CrossSeedInput {
            auto: cfg.include_cross_seed,
            dirs: vec![cfg.dir.clone()],
            staging_dir: None,
            relays: relays.clone(),
            dry_run: false,
            filter: None,
            model_type: None,
            limit: None,
            authors: Vec::new(),
            trackers: Vec::new(),
            watch_interval_ms: Some(30 * 60_000),
            policy: None,
            engine_options: crate::util::EngineOptions {
                dht: true,
                upload_limit: Some(cfg.upload_limit_bytes),
                download_limit: cfg.download_limit_bytes,
                torrent_port: Some(cfg.bt_port),
                max_conns: Some(cfg.max_conns),
            },
        },
        transport,
        &mut cs_buf,
    )?;

    // Pull selected endangered models sequentially via pinned HTTPS web seeds
    let mut pulled: Vec<Value> = Vec::new();
    for item in &picked {
        let dest = Path::new(&cfg.dir)
            .join(sanitize_model_folder(&item.model_id))
            .to_string_lossy()
            .to_string();
        let (ok, bytes) = match run_download(
            &DownloadInput {
                model_id: item.model_id.clone(),
                dir: dest.clone(),
                relays: relays.clone(),
                revision: item.revision.clone(),
                slice: None,
                slice_target_bytes: None,
                authors: Vec::new(),
                p2p: false,
                no_default_trackers: false,
                peer_timeout_ms: None,
                stall_timeout_ms: None,
                trackers: Vec::new(),
                seed: None,
                engine_options: crate::util::EngineOptions {
                    dht: true,
                    upload_limit: Some(cfg.upload_limit_bytes),
                    download_limit: cfg.download_limit_bytes,
                    torrent_port: Some(cfg.bt_port),
                    max_conns: Some(cfg.max_conns),
                },
            },
            transport,
        ) {
            // pledge.ts:753 (e807da9): bytes = totalSize only when the
            // download exited 0; a non-zero exit (unverified) reports 0
            // and cleans up orphaned partial files (pledge.ts:763).
            Ok(0) => {
                cs.request_adoption();
                (true, item.total_size)
            }
            Ok(_) => {
                remove_partial_files(Path::new(&dest));
                (false, 0)
            }
            Err(_) => {
                remove_partial_files(Path::new(&dest));
                (false, 0)
            }
        };
        pulled.push(json!({
            "modelId": item.model_id,
            "ok": ok,
            "bytes": bytes,
        }));
    }

    let mut result = json!({
        "ok": true,
        "mode": "pledge",
        "configPath": config_path,
        "dir": cfg.dir,
        "diskBudget": fmt_size(cfg.disk_budget_bytes),
        "uploadLimit": format!("{}/s", fmt_size(cfg.upload_limit_bytes)),
        "btPort": cfg.bt_port,
        "pulled": pulled,
    });
    if let Some(sr) = &startup_result {
        result
            .as_object_mut()
            .unwrap()
            .insert("startup".into(), sr.json());
    }
    write_json_pretty(out, &result);

    // hand off to the running cross-seed daemon's watch loop (pledge.ts:794)
    let _code = cs.watch_loop(transport, &mut cs_buf)?;
    let s = String::from_utf8_lossy(&cs_buf);
    let _ = writeln!(out, "{s}");
    Ok(0)
}

/// Default stats fetch over HTTP or HTTPS (rustls); returns an error on
/// failure so pledge degrades gracefully to local cross-seeding.
pub fn default_fetch_json(url: &str) -> Result<Value, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut resp = agent
        .get(url)
        .header("Accept", "application/json")
        .header("User-Agent", crate::update::USER_AGENT)
        .call()
        .map_err(|e| format!("fetch {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status < 200 || status >= 300 {
        return Err(format!("HTTP {status} fetching {url}"));
    }
    let body = resp
        .body_mut()
        .read_to_vec()
        .map_err(|e| format!("read response: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("parse stats json: {e}"))
}

/// Convenience wrapper used by the cross-seed handoff.
fn run_download(input: &DownloadInput, transport: &dyn RelayTransport) -> Res<i32> {
    let mut buf: Vec<u8> = Vec::new();
    crate::download::run_download(input, transport, &mut buf)
}

#[cfg(test)]
mod compact_catalog_tests {
    use super::*;

    #[test]
    fn rehydrates_compact_v2_catalog_for_pledge_and_ui() {
        let pk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let body = json!({
            "v": 2,
            "generatedAt": 1770000000,
            "pubkeys": [pk],
            "rows": [
                [
                    "deepseek-ai/DeepSeek-V4.1-Flash-1214",
                    null,
                    0,
                    "1111111111111111111111111111111111111111",
                    null,
                    null,
                    1073741824u64,
                    ["safetensors"],
                    "mit",
                    "deepseek_v3",
                    "fp8",
                    "763B",
                    null,
                    "main",
                    0,
                    0,
                    1,
                    128,
                    ["bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"],
                    2,
                    14,
                    50,
                    1769999900,
                    0,
                    1769990000
                ],
                [
                    "HuggingFaceFW/fineweb-edu",
                    "FineWeb Edu",
                    1,
                    "2222222222222222222222222222222222222222",
                    null,
                    null,
                    536870912u64,
                    ["parquet"],
                    "odc-by",
                    null,
                    null,
                    null,
                    null,
                    null,
                    0,
                    -1,
                    0,
                    140,
                    null,
                    0,
                    0,
                    null,
                    null,
                    -1,
                    1769980000
                ]
            ]
        });

        let objs = rehydrate_compact_catalog_value(&body).expect("v2 rehydration");
        assert_eq!(objs.len(), 2);
        assert_eq!(objs[0]["title"], "deepseek-ai/DeepSeek-V4.1-Flash-1214");
        assert_eq!(
            objs[0]["upstream"],
            "https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214"
        );
        assert_eq!(objs[0]["pubkey"], pk);
        assert_eq!(objs[0]["filesCount"], 128);
        assert_eq!(objs[0]["ipfsCids"][0], "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi");
        assert_eq!(objs[1]["type"], "dataset");
        assert_eq!(
            objs[1]["upstream"],
            "https://huggingface.co/datasets/HuggingFaceFW/fineweb-edu"
        );
        assert_eq!(objs[1]["hashesPublished"], false);

        let entries = fetch_stats_archives(&body);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].model_id, "deepseek-ai/DeepSeek-V4.1-Flash-1214");
        assert_eq!(entries[0].seeders, 2);
        assert_eq!(entries[0].leechers, 14);
        assert_eq!(entries[0].hashes_published, Some(true));
        assert_eq!(entries[0].revision.as_deref(), Some("main"));
        assert_eq!(entries[1].hashes_published, Some(false));
    }
}