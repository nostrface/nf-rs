//! Zero-latency 24h cached update check and SHA-256-verified self-upgrade (`nf upgrade`).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const FLAVOR: &str = "rust";
pub const USER_AGENT: &str = concat!("nf-rs/", env!("CARGO_PKG_VERSION"));
pub const DEFAULT_RELEASES_URL: &str = "https://nostrface.co/api/releases";
const CHECK_INTERVAL_SECS: u64 = 24 * 3600;
const PASSIVE_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    #[serde(rename = "checkedAt", default)]
    checked_at: u64,
    #[serde(default)]
    latest: std::collections::HashMap<String, String>,
}

pub struct UpgradeOptions {
    pub current_version: String,
    pub target_version: Option<String>,
    pub force: bool,
    pub check_only: bool,
    pub exec_path: Option<PathBuf>,
    pub releases_url: Option<String>,
    pub download_base: Option<String>,
}

pub fn normalize_version(v: &str) -> String {
    v.trim().trim_start_matches('v').to_string()
}

fn parse_semver(v: &str) -> ([u64; 3], String) {
    let clean = normalize_version(v);
    let (main, pre) = match clean.split_once('-') {
        Some((m, p)) => (m, p.to_string()),
        None => (clean.as_str(), String::new()),
    };
    let main = main.split('+').next().unwrap_or(main);
    let mut nums = [0u64; 3];
    for (i, part) in main.split('.').take(3).enumerate() {
        nums[i] = part.parse::<u64>().unwrap_or(0);
    }
    (nums, pre)
}

/// Compare two semver strings (with or without leading `v`).
pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let (pa, pre_a) = parse_semver(a);
    let (pb, pre_b) = parse_semver(b);
    match pa.cmp(&pb) {
        std::cmp::Ordering::Equal => match (pre_a.is_empty(), pre_b.is_empty()) {
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            _ => pre_a.cmp(&pre_b),
        },
        other => other,
    }
}

fn is_valid_tag(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('v') else { return false };
    let core = rest.split('-').next().unwrap_or(rest);
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn extract_tag_from_str(s: &str) -> Option<String> {
    let idx = s.rfind("/tag/")?;
    let candidate = s[idx + 5..].trim_matches(|c| c == '/' || c == '"' || c == '\'');
    if is_valid_tag(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

pub fn disabled_by_env() -> bool {
    for k in ["NF_NO_UPDATE_CHECK", "OW_NO_UPDATE_CHECK", "NO_UPDATE_NOTIFIER", "CI"] {
        if let Ok(v) = std::env::var(k) {
            let l = v.trim().to_ascii_lowercase();
            if l == "1" || l == "true" || l == "yes" {
                return true;
            }
        }
    }
    false
}

pub fn cache_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let t = xdg.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t).join("nostrface").join("update-check.json"));
        }
    }
    if let Some(home) = crate::util::user_home_dir() {
        return Some(
            home.join(".cache")
                .join("nostrface")
                .join("update-check.json"),
        );
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let t = local.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t).join("nostrface").join("update-check.json"));
        }
    }
    None
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_cache(path: &Path) -> Option<CacheFile> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<CacheFile>(&raw).ok()
}

fn write_cache(path: &Path, cache: &CacheFile) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(cache) {
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, &bytes).is_ok() {
            let _ = crate::util::atomic_rename_retry(&tmp, path);
        }
    }
}

fn configured_proxy_url() -> Option<String> {
    if let Some(p) = nf_core::relay::effective_nostr_proxy() {
        return Some(p);
    }
    for k in ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy"] {
        if let Ok(v) = std::env::var(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn resolve_latest(flavor: &str, releases_url: Option<&str>, timeout: Duration) -> Result<String, String> {
    let url = releases_url
        .map(|s| s.to_string())
        .or_else(|| std::env::var("NF_RELEASES_URL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_RELEASES_URL.to_string());

    let proxy = configured_proxy_url()
        .as_deref()
        .map(|raw| raw.replace("socks5h://", "socks5://"))
        .and_then(|p| ureq::Proxy::new(&p).ok());

    let mut cfg_builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(timeout));
    if let Some(ref p) = proxy {
        cfg_builder = cfg_builder.proxy(Some(p.clone()));
    }
    let agent = ureq::Agent::new_with_config(cfg_builder.build());

    // 1. Primary: edge-cached nostrface.co/api/releases
    if let Ok(mut resp) = agent.get(&url).header("User-Agent", USER_AGENT).call() {
        if resp.status().as_u16() == 200 {
            if let Ok(text) = resp.body_mut().read_to_string() {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(tag) = val.get(flavor).and_then(|v| v.as_str()) {
                        if is_valid_tag(tag) {
                            return Ok(tag.to_string());
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback: GitHub web redirect (rate-limit-free)
    let repo = if flavor.eq_ignore_ascii_case("go") {
        "nostrface/nf-go"
    } else {
        "nostrface/nf-rs"
    };
    let mut no_redir_builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(timeout));
    if let Some(p) = proxy {
        no_redir_builder = no_redir_builder.proxy(Some(p));
    }
    let no_redir = ureq::Agent::new_with_config(no_redir_builder.build());
    let gh_url = format!("https://github.com/{repo}/releases/latest");
    let resp = no_redir
        .head(&gh_url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("failed to check latest release: {e}"))?;
    if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
        if let Some(tag) = extract_tag_from_str(loc) {
            return Ok(tag);
        }
    }
    Err(format!("unable to determine latest release tag for {repo}"))
}

/// Zero-latency passive check: prints one stderr line if local 24h cache knows
/// of a newer release, and kicks off a detached background refresh when stale.
pub fn check_passive(current_version: &str, flavor: &str) {
    if disabled_by_env() || current_version.is_empty() || current_version == "dev" {
        return;
    }
    let Some(path) = cache_path() else { return };
    let now = now_secs();
    if let Some(cached) = read_cache(&path) {
        if let Some(latest) = cached.latest.get(flavor) {
            if compare_semver(latest, current_version) == std::cmp::Ordering::Greater {
                let mut err = io::stderr().lock();
                let _ = writeln!(
                    err,
                    "[nf] update available: v{} -> {} (run: nf upgrade)",
                    normalize_version(current_version),
                    latest
                );
                let _ = err.flush();
            }
        }
        if now.saturating_sub(cached.checked_at) < CHECK_INTERVAL_SECS {
            return;
        }
    }
    if nf_core::relay::effective_nostr_proxy().is_some() {
        return;
    }

    let flavor_owned = flavor.to_string();
    std::thread::spawn(move || {
        if let Ok(tag) = resolve_latest(&flavor_owned, None, PASSIVE_TIMEOUT) {
            let mut c = read_cache(&path).unwrap_or_default();
            c.checked_at = now_secs();
            c.latest.insert(flavor_owned, tag);
            write_cache(&path, &c);
        }
    });
}

pub fn target_triple() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-gnu"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        (os, arch) => Err(format!("unsupported platform {os}/{arch}")),
    }
}

pub fn asset_name_for(tag: &str, triple: &str) -> String {
    let ext = if triple.contains("windows") { "zip" } else { "tar.gz" };
    format!("nf-{tag}-{triple}.{ext}")
}

fn parse_checksum_for(sums: &str, asset: &str) -> Option<String> {
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let Some(raw_name) = parts.next() else { continue };
        let name = raw_name.trim_start_matches('*').trim_start_matches("./");
        if name == asset {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn find_extracted_binary(dir: &Path, bin_name: &str) -> Option<PathBuf> {
    let direct = dir.join(bin_name);
    if direct.is_file() {
        return Some(direct);
    }
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|s| s.to_str()) == Some(bin_name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_extracted_binary(&p, bin_name) {
                return Some(found);
            }
        }
    }
    None
}

pub fn run_version(out: &mut dyn Write) -> crate::cli::Res<i32> {
    crate::util::write_json_pretty(
        out,
        &json!({
            "ok": true,
            "version": VERSION,
            "flavor": FLAVOR,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }),
    );
    Ok(0)
}

pub fn upgrade(opts: UpgradeOptions) -> Result<serde_json::Value, String> {
    use sha2::{Digest, Sha256};

    let target = match opts.target_version {
        Some(t) if !t.trim().is_empty() => {
            let trimmed = t.trim();
            if trimmed.starts_with('v') {
                trimmed.to_string()
            } else {
                format!("v{trimmed}")
            }
        }
        _ => resolve_latest(FLAVOR, opts.releases_url.as_deref(), Duration::from_secs(15))?,
    };

    let exec_path = match opts.exec_path {
        Some(p) => crate::util::strip_verbatim_prefix(p),
        None => {
            let cur = std::env::current_exe().map_err(|e| format!("locate executable: {e}"))?;
            crate::util::clean_canonicalize(&cur)
                .unwrap_or_else(|_| crate::util::strip_verbatim_prefix(cur))
        }
    };

    if let Some(cp) = cache_path() {
        let mut c = read_cache(&cp).unwrap_or_default();
        c.checked_at = now_secs();
        c.latest.insert(FLAVOR.to_string(), target.clone());
        write_cache(&cp, &c);
    }

    let from_ver = normalize_version(&opts.current_version);
    let to_ver = normalize_version(&target);

    if opts.check_only {
        let avail = !from_ver.is_empty()
            && compare_semver(&to_ver, &from_ver) == std::cmp::Ordering::Greater;
        return Ok(json!({
            "ok": true,
            "flavor": FLAVOR,
            "from": from_ver,
            "to": to_ver,
            "updated": false,
            "updateAvailable": avail,
            "check": true,
            "path": exec_path.to_string_lossy(),
        }));
    }

    if !opts.force
        && !from_ver.is_empty()
        && compare_semver(&to_ver, &from_ver) != std::cmp::Ordering::Greater
    {
        return Ok(json!({
            "ok": true,
            "flavor": FLAVOR,
            "from": from_ver,
            "to": to_ver,
            "updated": false,
            "path": exec_path.to_string_lossy(),
        }));
    }

    let triple = target_triple()?;
    let asset = asset_name_for(&target, triple);
    let base = opts
        .download_base
        .unwrap_or_else(|| format!("https://github.com/nostrface/nf-rs/releases/download/{target}"));
    let base = base.trim_end_matches('/');

    eprintln!("[nf] upgrading {FLAVOR}: v{from_ver} -> {target} ({asset})");

    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .build(),
    );

    // 1. Fetch SHA256SUMS
    let mut sums_resp = agent
        .get(&format!("{base}/SHA256SUMS"))
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("fetch SHA256SUMS: {e}"))?;
    if sums_resp.status().as_u16() != 200 {
        return Err(format!("fetch SHA256SUMS: HTTP {}", sums_resp.status().as_u16()));
    }
    let sums_text = sums_resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("read SHA256SUMS: {e}"))?;
    let expected_hash = parse_checksum_for(&sums_text, &asset)
        .ok_or_else(|| format!("asset {asset:?} not listed in SHA256SUMS"))?;

    // 2. Download archive to an unpredictable private temp dir next to exec_path while verifying SHA-256
    let parent_dir = exec_path
        .parent()
        .ok_or_else(|| format!("invalid executable path: {}", exec_path.display()))?;
    let work_dir = create_upgrade_work_dir(parent_dir)?;

    let result = (|| -> Result<String, String> {
        let archive_path = work_dir.join(&asset);
        let mut dl_resp = agent
            .get(&format!("{base}/{asset}"))
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("download {asset}: {e}"))?;
        if dl_resp.status().as_u16() != 200 {
            return Err(format!("download {asset}: HTTP {}", dl_resp.status().as_u16()));
        }

        let mut out_file = std::fs::File::create(&archive_path)
            .map_err(|e| format!("create {}: {e}", archive_path.display()))?;
        let mut reader = dl_resp.body_mut().as_reader();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("read {asset}: {e}"))?;
            if n == 0 {
                break;
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| format!("write {asset}: {e}"))?;
            hasher.update(&buf[..n]);
        }
        out_file.flush().map_err(|e| format!("flush {asset}: {e}"))?;
        drop(out_file);

        let actual_hash = hex::encode(hasher.finalize());
        if actual_hash != expected_hash {
            return Err(format!(
                "SHA-256 mismatch for {asset}: expected {expected_hash}, got {actual_hash}"
            ));
        }

        // 3. Extract binary into work_dir/extract
        let extract_dir = work_dir.join("extract");
        std::fs::create_dir_all(&extract_dir).map_err(|e| format!("mkdir extract: {e}"))?;
        if asset.ends_with(".tar.gz") {
            let status = std::process::Command::new("tar")
                .arg("-xzf")
                .arg(&archive_path)
                .arg("-C")
                .arg(&extract_dir)
                .status()
                .map_err(|e| format!("run tar: {e}"))?;
            if !status.success() {
                return Err(format!("tar extract failed with status {status}"));
            }
        } else {
            let zip_clean = crate::util::strip_verbatim_prefix(archive_path.clone());
            let dst_clean = crate::util::strip_verbatim_prefix(extract_dir.clone());
            let status = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Expand-Archive -Force -LiteralPath $env:NF_UPGRADE_ZIP -DestinationPath $env:NF_UPGRADE_DST",
                ])
                .env("NF_UPGRADE_ZIP", &zip_clean)
                .env("NF_UPGRADE_DST", &dst_clean)
                .status()
                .map_err(|e| format!("run Expand-Archive: {e}"))?;
            if !status.success() {
                return Err(format!("Expand-Archive failed with status {status}"));
            }
        }

        let bin_name = if cfg!(windows) { "nf.exe" } else { "nf" };
        let extracted = find_extracted_binary(&extract_dir, bin_name)
            .ok_or_else(|| format!("binary {bin_name:?} not found inside {asset}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&extracted, std::fs::Permissions::from_mode(0o755));
        }

        replace_executable_with_rollback(&extracted, &exec_path, cfg!(windows))?;
        Ok(actual_hash)
    })();

    let _ = std::fs::remove_dir_all(&work_dir);
    let actual_hash = result?;

    eprintln!("[nf] upgraded {} to {target} (sha256 ok)", exec_path.display());
    Ok(json!({
        "ok": true,
        "flavor": FLAVOR,
        "from": from_ver,
        "to": to_ver,
        "updated": true,
        "path": exec_path.to_string_lossy(),
        "asset": asset,
        "sha256": actual_hash,
    }))
}

fn replace_executable_with_rollback(
    extracted: &Path,
    exec_path: &Path,
    backup_first: bool,
) -> Result<(), String> {
    if backup_first {
        let old_path = exec_path.with_extension("exe.old");
        let _ = std::fs::remove_file(&old_path);
        let backed_up = if exec_path.exists() {
            crate::util::atomic_rename_retry(exec_path, &old_path)
                .map_err(|e| format!("backup old binary: {e}"))?;
            true
        } else {
            false
        };
        if let Err(e) = crate::util::atomic_rename_retry(extracted, exec_path) {
            if backed_up {
                let _ = std::fs::rename(&old_path, exec_path);
            }
            return Err(format!("replace {}: {e}", exec_path.display()));
        }
        Ok(())
    } else {
        crate::util::atomic_rename_retry(extracted, exec_path)
            .map_err(|e| format!("replace {}: {e}", exec_path.display()))
    }
}

fn create_upgrade_work_dir(parent_dir: &Path) -> Result<PathBuf, String> {
    for _ in 0..8 {
        let mut rand_bytes = [0u8; 16];
        nf_core::event::fill_random_bytes(&mut rand_bytes)?;
        let candidate = parent_dir.join(format!(".nf-upgrade-{}", hex::encode(rand_bytes)));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp dir in {}: {e}", parent_dir.display())),
        }
    }
    Err(format!(
        "create temp dir in {}: exceeded collision retries",
        parent_dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_work_dir_is_random_and_private() {
        let dir = std::env::temp_dir().join(format!("nf-upgrade-workdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let d1 = create_upgrade_work_dir(&dir).unwrap();
        let d2 = create_upgrade_work_dir(&dir).unwrap();
        assert_ne!(d1, d2, "temp upgrade dirs must have random unpredictable suffixes");
        assert!(d1.file_name().unwrap().to_string_lossy().starts_with(".nf-upgrade-"));
        assert!(d1.file_name().unwrap().to_string_lossy().len() > ".nf-upgrade-".len() + 16);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&d1).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "upgrade temp dir must be 0o700");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_backup_replace_rolls_back_on_rename_failure() {
        let dir = std::env::temp_dir().join(format!("nf-upgrade-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exec_path = dir.join("nf.exe");
        std::fs::write(&exec_path, b"original-nf-binary").unwrap();
        let missing_extracted = dir.join("nonexistent-new-nf.exe");

        let err = replace_executable_with_rollback(&missing_extracted, &exec_path, true)
            .expect_err("replace must fail when extracted binary is missing");
        assert!(err.contains("replace"), "{err}");
        assert_eq!(
            std::fs::read(&exec_path).expect("original binary restored by rollback"),
            b"original-nf-binary"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn semver_ordering() {
        assert_eq!(compare_semver("v0.1.2", "0.1.2"), std::cmp::Ordering::Equal);
        assert_eq!(compare_semver("v0.1.3", "v0.1.2"), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver("v0.10.0", "v0.2.9"), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver("v0.1.3-rc1", "v0.1.3"), std::cmp::Ordering::Less);
    }

    #[test]
    fn checksum_parser_matches_asset() {
        let sums = "deadbeef  nf-v0.1.3-aarch64-apple-darwin.tar.gz\ncafebabe  ./nf-v0.1.3-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            parse_checksum_for(sums, "nf-v0.1.3-aarch64-apple-darwin.tar.gz").as_deref(),
            Some("deadbeef")
        );
        assert_eq!(
            parse_checksum_for(sums, "nf-v0.1.3-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some("cafebabe")
        );
        assert!(parse_checksum_for(sums, "other.tar.gz").is_none());
    }
}
