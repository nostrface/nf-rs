//! `nf cross-seed` — parity of apps/cli/src/cross-seed.ts (baseline 0d97eeb +
//! --upload-limit rate semantics from parseByteRate).
//!
//! Real path: discover the model stores (HF hub / Ollama blobs / LM Studio /
//! ModelScope), scan them for files whose sha256 matches the kind-2003
//! events' file tags, stage a symlink tree per matched swarm under
//! `$XDG_DATA_HOME/nostrface/cross-seed/<infohash>`, obtain the torrent bytes
//! from an existing .torrent matching the infohash (or rebuild via nf-core
//! `create_hybrid_torrent` and verify), and seed the swarm from disk with
//! `Engine::start_seed_dir` under the engine-wide aggregate bytes/sec cap of
//! `--upload-limit`. The `--daemon`/`--watch` rescan loop emits
//! `watch-adopted` lines and a final `{ok:true,seeded:true,swarms,uploaded,ms}`.

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::bech32::decode_bech32;
use crate::cli::Res;
use crate::engine::{load_engine, Engine};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::{write_json_compact, write_json_pretty, EngineOptions};

#[derive(Clone)]
pub struct CrossSeedInput {
    pub auto: bool,
    pub dirs: Vec<String>,
    pub staging_dir: Option<String>,
    pub relays: Vec<String>,
    pub dry_run: bool,
    pub filter: Option<String>,
    pub model_type: Option<String>,
    pub limit: Option<u64>,
    pub authors: Vec<String>,
    pub trackers: Vec<String>,
    pub watch_interval_ms: Option<u64>,
    pub policy: Option<crate::util::SeedPolicy>,
    pub engine_options: EngineOptions,
}

#[derive(Debug, Clone)]
pub struct ScanRoot {
    pub kind: String,
    pub dir: String,
}

/// Skipped directory names (cross-seed.ts:162 `SKIP_DIRS`).
const SKIP_DIRS: [&str; 5] = [".git", ".locks", "node_modules", "__pycache__", ".Trash"];
/// Skipped file suffixes (cross-seed.ts:163 `SKIP_SUFFIXES`).
const SKIP_SUFFIXES: [&str; 5] = [".incomplete", ".part", ".lock", ".tmp", ".downloading"];

/// discoverDefaultModelDirs (cross-seed.ts:119-160): HF hub cache, Ollama
/// blobs, LM Studio and ModelScope hub roots, resolved and deduped, keeping
/// only existing dirs. Returns just the directory paths (the committed API
/// shape used by pledge.rs).
pub fn discover_default_model_dirs() -> Vec<String> {
    discover_default_scan_roots()
        .into_iter()
        .map(|r| r.dir)
        .collect()
}

pub fn discover_default_scan_roots() -> Vec<ScanRoot> {
    let home_opt = crate::util::user_home_dir();
    let xdg_cache_opt = std::env::var("XDG_CACHE_HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_opt.as_ref().map(|h| h.join(".cache")));

    let mut candidates: Vec<ScanRoot> = Vec::new();
    let hf_opt = std::env::var("HF_HUB_CACHE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HF_HOME")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join("hub"))
        })
        .or_else(|| xdg_cache_opt.as_ref().map(|c| c.join("huggingface").join("hub")));
    if let Some(hf) = hf_opt {
        candidates.push(ScanRoot {
            kind: "huggingface".into(),
            dir: hf.to_string_lossy().to_string(),
        });
    }

    if let Some(models) = std::env::var("OLLAMA_MODELS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        candidates.push(ScanRoot {
            kind: "ollama".into(),
            dir: PathBuf::from(models)
                .join("blobs")
                .to_string_lossy()
                .to_string(),
        });
    }
    if let Some(ref home) = home_opt {
        candidates.push(ScanRoot {
            kind: "ollama".into(),
            dir: home
                .join(".ollama")
                .join("models")
                .join("blobs")
                .to_string_lossy()
                .to_string(),
        });
    }
    #[cfg(not(windows))]
    candidates.push(ScanRoot {
        kind: "ollama".into(),
        dir: "/usr/share/ollama/.ollama/models/blobs".into(),
    });

    if let Some(ref home) = home_opt {
        candidates.push(ScanRoot {
            kind: "lmstudio".into(),
            dir: home
                .join(".lmstudio")
                .join("models")
                .to_string_lossy()
                .to_string(),
        });
    }
    if let Some(ref xdg_cache) = xdg_cache_opt {
        candidates.push(ScanRoot {
            kind: "lmstudio".into(),
            dir: xdg_cache
                .join("lm-studio")
                .join("models")
                .to_string_lossy()
                .to_string(),
        });
    }

    let ms_base_opt = std::env::var("MODELSCOPE_CACHE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| xdg_cache_opt.as_ref().map(|c| c.join("modelscope")));
    if let Some(ms_base) = ms_base_opt {
        candidates.push(ScanRoot {
            kind: "modelscope".into(),
            dir: ms_base.join("hub").to_string_lossy().to_string(),
        });
    }

    // OpenAgents model store
    if let Some(ref home) = home_opt {
        candidates.push(ScanRoot {
            kind: "openagents".into(),
            dir: home
                .join(".openagents")
                .join("models")
                .to_string_lossy()
                .to_string(),
        });
    }

    dedupe_existing(candidates)
}

fn dedupe_existing(roots: Vec<ScanRoot>) -> Vec<ScanRoot> {
    let mut out: Vec<ScanRoot> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for root in roots {
        let dir = Path::new(&root.dir);
        let resolved = crate::util::clean_canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !resolved.exists() || !seen.insert(resolved.clone()) {
            continue;
        }
        out.push(ScanRoot {
            kind: root.kind,
            dir: resolved.to_string_lossy().to_string(),
        });
    }
    out
}

/// buildScanRoots (cross-seed.ts:452-472): auto-discover when `--dirs` is
/// empty (wantAuto = input.auto || dirs.is_empty()), plus explicit `--dir`
/// folders, deduped by resolved path and filtered to existing dirs.
pub fn build_scan_roots(input: &CrossSeedInput) -> Vec<ScanRoot> {
    let mut roots: Vec<ScanRoot> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let add = |root: ScanRoot, seen: &mut HashSet<PathBuf>, roots: &mut Vec<ScanRoot>| {
        let dir = Path::new(&root.dir);
        let resolved = crate::util::clean_canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !resolved.exists() || !seen.insert(resolved.clone()) {
            return;
        }
        roots.push(ScanRoot {
            kind: root.kind,
            dir: resolved.to_string_lossy().to_string(),
        });
    };

    let want_auto = input.auto || input.dirs.is_empty();
    if want_auto {
        for root in discover_default_scan_roots() {
            add(root, &mut seen, &mut roots);
        }
    }
    for d in &input.dirs {
        add(
            ScanRoot {
                kind: "custom".into(),
                dir: d.clone(),
            },
            &mut seen,
            &mut roots,
        );
    }
    roots
}

/// defaultStagingRoot (cross-seed.ts:113-116):
/// `$XDG_DATA_HOME|~/.local/share/nostrface/cross-seed`.
pub fn default_staging_root() -> String {
    crate::util::user_data_dir(None)
        .join("nostrface")
        .join("cross-seed")
        .to_string_lossy()
        .to_string()
}

/// A local file whose sha256 matches one of the event's file tags.
#[derive(Debug, Clone)]
pub struct LocalMatchedFile {
    pub abs_path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub source: String,
}

#[derive(Debug, Default, Clone)]
pub struct ScanSummary {
    pub files_visited: u64,
    pub files_size_matched: u64,
    pub files_hashed: u64,
    pub ollama_fast_matches: u64,
}

fn file_inode_key(meta: &std::fs::Metadata, target: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = target;
        format!("{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        target.to_string_lossy().to_string()
    }
}

fn file_hash_cache_key(meta: &std::fs::Metadata, target: &Path) -> String {
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i128)
        .unwrap_or(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = target;
        format!("{}:{}:{}:{}", meta.dev(), meta.ino(), meta.len(), mtime_ms)
    }
    #[cfg(not(unix))]
    {
        format!("{}:{}:{}", target.to_string_lossy(), meta.len(), mtime_ms)
    }
}

fn create_file_symlink(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(src, dst).or_else(|_| std::fs::hard_link(src, dst))
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::hard_link(src, dst)
    }
}

/// normalizeAuthorKey (cross-seed.ts:166-173): npub1... -> lowercase hex.
pub fn normalize_author_key(a: &str) -> String {
    let s = a.trim();
    if s.len() > 5 && s.starts_with("npub1") {
        if let Ok((hrp, data)) = decode_bech32(s) {
            if hrp == "npub" && data.len() == 32 {
                return data.iter().map(|b| format!("{b:02x}")).collect();
            }
        }
    }
    s.to_lowercase()
}

/// Ollama fast match ONLY via filename `^sha256[-:]([0-9a-f]{64})$`
/// (cross-seed.ts:164,317-331), case-insensitive.
fn ollama_blob_hash(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let rest = n
        .strip_prefix("sha256-")
        .or_else(|| n.strip_prefix("sha256:"))?;
    if rest.len() != 64 || !rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(rest.to_string())
}

fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut digest = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// filterEligibleEvents (cross-seed.ts:222-280): author normalization
/// (npub -> hex), type/filter matching, per-file sha256 + size validity,
/// dedupe by infohash keeping the newest event, sorted by model id.
fn filter_eligible_events(
    events: Vec<nf_core::nip35::ParsedModelEvent>,
    model_type: Option<&str>,
    filter: Option<&str>,
    authors: &[String],
) -> Vec<nf_core::nip35::ParsedModelEvent> {
    let author_set: HashSet<String> = authors
        .iter()
        .map(|a| normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();
    let filter_lower = filter.map(|f| f.trim().to_lowercase());
    let mut by_hash: HashMap<String, nf_core::nip35::ParsedModelEvent> = HashMap::new();
    for parsed in events {
        if !author_set.is_empty() && !author_set.contains(&parsed.event.pubkey.to_lowercase()) {
            continue;
        }
        if let Some(t) = model_type {
            if parsed.model_type.as_str() != t {
                continue;
            }
        }
        if let Some(f) = &filter_lower {
            let oap_match = parsed
                .oap_content_id
                .as_ref()
                .is_some_and(|id| id.to_lowercase().contains(f));
            if !parsed.title.to_lowercase().contains(f)
                && !parsed.model_id.to_lowercase().contains(f)
                && !parsed.info_hash_hex.to_lowercase().contains(f)
                && !oap_match
            {
                continue;
            }
        }
        if parsed.files.is_empty() {
            continue;
        }
        // every file needs a valid 64-hex sha256 and a nonzero size
        let valid = parsed.files.iter().all(|f| {
            f.size > 0
                && f.sha256.as_ref().is_some_and(|h| {
                    h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())
                })
        });
        if !valid {
            continue;
        }
        // Skip compacted >440 KiB archiver events whose inline file list was truncated.
        let inline_files_total: u64 = parsed.files.iter().map(|f| f.size).sum();
        if parsed.total_size > 0 && inline_files_total < parsed.total_size {
            continue;
        }
        let key = parsed.info_hash_hex.to_lowercase();
        match by_hash.get(&key) {
            Some(prev) if prev.event.created_at >= parsed.event.created_at => {}
            _ => {
                by_hash.insert(key, parsed);
            }
        }
    }
    let mut out: Vec<nf_core::nip35::ParsedModelEvent> = by_hash.into_values().collect();
    out.sort_by(|a, b| a.model_id.cmp(&b.model_id));
    out
}

/// scanLocalStores (cross-seed.ts:302-368): skip SKIP_DIRS/SKIP_SUFFIXES,
/// dedupe physical blobs by (dev, ino), realpath-resolve symlinks, Ollama
/// fast match only via the sha256 filename regex, skip re-hash when every
/// needed hash for that size is already found, and consult `hash_cache`
/// keyed by `(dev, ino, size, mtime_ms)` so watch/daemon rescans never
/// re-hash unchanged files.
pub fn scan_local_stores_with_cache(
    roots: &[ScanRoot],
    eligible: &[nf_core::nip35::ParsedModelEvent],
    mut hash_cache: Option<&mut HashMap<String, String>>,
) -> (HashMap<String, LocalMatchedFile>, ScanSummary) {
    // size -> needed sha256 hashes
    let mut size_map: HashMap<u64, HashSet<String>> = HashMap::new();
    for parsed in eligible {
        for f in &parsed.files {
            if let Some(hash) = &f.sha256 {
                size_map
                    .entry(f.size)
                    .or_default()
                    .insert(hash.to_lowercase());
            }
        }
    }

    let mut by_hash: HashMap<String, LocalMatchedFile> = HashMap::new();
    let mut summary = ScanSummary::default();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut visited_inodes: HashSet<String> = HashSet::new();

    for root in roots {
        let root_path = Path::new(&root.dir);
        walk_root(
            root_path,
            &root.kind,
            &size_map,
            &mut by_hash,
            &mut summary,
            &mut visited_dirs,
            &mut visited_inodes,
            hash_cache.as_deref_mut(),
        );
    }
    (by_hash, summary)
}

#[allow(clippy::too_many_arguments)]
fn walk_root(
    root: &Path,
    root_kind: &str,
    size_map: &HashMap<u64, HashSet<String>>,
    by_hash: &mut HashMap<String, LocalMatchedFile>,
    summary: &mut ScanSummary,
    visited_dirs: &mut HashSet<PathBuf>,
    visited_inodes: &mut HashSet<String>,
    mut hash_cache: Option<&mut HashMap<String, String>>,
) {
    let real = match crate::util::clean_canonicalize(root) {
        Ok(r) => r,
        Err(_) => return,
    };
    if !visited_dirs.insert(real.clone()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&real) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_DIRS.contains(&name.as_str()) {
            continue;
        }
        let abs = real.join(&name);
        // metadata follows symlinks; symlinked blobs resolve to the real file
        let Ok(meta) = std::fs::metadata(&abs) else {
            continue;
        };
        if meta.is_dir() {
            walk_root(
                &abs,
                root_kind,
                size_map,
                by_hash,
                summary,
                visited_dirs,
                visited_inodes,
                hash_cache.as_deref_mut(),
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if SKIP_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            continue;
        }
        summary.files_visited += 1;
        let Some(want) = size_map.get(&meta.len()) else {
            continue;
        };
        let target = crate::util::clean_canonicalize(&abs).unwrap_or_else(|_| abs.clone());
        // dedupe physical blobs by (dev, ino)
        let inode = file_inode_key(&meta, &target);
        if !visited_inodes.insert(inode) {
            continue;
        }
        summary.files_size_matched += 1;

        // Ollama fast match ONLY via the sha256 filename regex
        if let Some(h) = ollama_blob_hash(&name) {
            if want.contains(&h) && !by_hash.contains_key(&h) {
                by_hash.insert(
                    h.clone(),
                    LocalMatchedFile {
                        abs_path: target,
                        size: meta.len(),
                        sha256: h,
                        source: root_kind.to_string(),
                    },
                );
                summary.ollama_fast_matches += 1;
            }
            continue;
        }

        // skip re-hash when every needed hash for this size is already found
        if want.iter().all(|h| by_hash.contains_key(h)) {
            continue;
        }

        let cache_key = file_hash_cache_key(&meta, &target);
        let cached = hash_cache
            .as_deref()
            .and_then(|c| c.get(&cache_key).cloned());
        let digest = match cached {
            Some(d) => d,
            None => match sha256_file(&target) {
                Ok(d) => {
                    if let Some(cache) = hash_cache.as_deref_mut() {
                        cache.insert(cache_key, d.clone());
                    }
                    summary.files_hashed += 1;
                    d
                }
                Err(_) => continue,
            },
        };
        if want.contains(&digest) && !by_hash.contains_key(&digest) {
            by_hash.insert(
                digest.clone(),
                LocalMatchedFile {
                    abs_path: target,
                    size: meta.len(),
                    sha256: digest,
                    source: root_kind.to_string(),
                },
            );
        }
    }
}

/// matchCompleteSwarms (cross-seed.ts:406-429): every file of the event must
/// be present locally by sha256 + size; `--limit` applies to the MATCHED
/// swarms, not to the eligible events.
fn match_complete_swarms(
    eligible: &[nf_core::nip35::ParsedModelEvent],
    by_hash: &HashMap<String, LocalMatchedFile>,
    limit: Option<u64>,
) -> Vec<(usize, Vec<String>)> {
    let mut matched: Vec<(usize, Vec<String>)> = Vec::new();
    for (idx, parsed) in eligible.iter().enumerate() {
        let mut sources: HashSet<String> = HashSet::new();
        let mut complete = true;
        for f in &parsed.files {
            let Some(hash) = &f.sha256 else {
                complete = false;
                break;
            };
            match by_hash.get(&hash.to_lowercase()) {
                Some(m) if m.size == f.size => {
                    sources.insert(m.source.clone());
                }
                _ => {
                    complete = false;
                    break;
                }
            }
        }
        if complete {
            matched.push((idx, sources.into_iter().collect()));
            if let Some(l) = limit {
                if matched.len() as u64 >= l {
                    break;
                }
            }
        }
    }
    matched
}

/// stageSymlinks (cross-seed.ts:374-403): symlink (or hardlink fallback on
/// Windows without Developer Mode) the matched blobs into the `nf`-managed
/// `<stagingRoot>/<infohash>/<relative file name>` tree.
fn stage_symlinks(
    staging_root: &Path,
    parsed: &nf_core::nip35::ParsedModelEvent,
    by_hash: &HashMap<String, LocalMatchedFile>,
) -> Result<PathBuf, String> {
    let swarm_dir = staging_root.join(parsed.info_hash_hex.to_lowercase());
    std::fs::create_dir_all(&swarm_dir)
        .map_err(|e| format!("cross-seed: create staging dir: {e}"))?;
    for f in &parsed.files {
        let link_path = crate::download::safe_join(&swarm_dir, &f.name).ok_or_else(|| {
            format!(
                "cross-seed: unsafe file name in event: {}",
                f.name
            )
        })?;
        let hash = f
            .sha256
            .as_ref()
            .ok_or_else(|| format!("cross-seed: missing sha256 for {}", f.name))?;
        let local = by_hash
            .get(&hash.to_lowercase())
            .ok_or_else(|| format!("cross-seed: missing matched file for {}", f.name))?;
        if let Some(parent) = link_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cross-seed: create parent dir: {e}"))?;
        }
        match std::fs::symlink_metadata(&link_path) {
            Ok(m) if m.file_type().is_symlink() || m.file_type().is_file() => {
                std::fs::remove_file(&link_path).map_err(|e| {
                    format!(
                        "cross-seed: remove existing staged entry {}: {e}",
                        link_path.display()
                    )
                })?;
            }
            Ok(_) => {
                return Err(format!(
                    "cross-seed: refusing to overwrite directory at {}",
                    link_path.display()
                ));
            }
            Err(_) => {}
        }
        create_file_symlink(&local.abs_path, &link_path).map_err(|e| {
            format!(
                "cross-seed: symlink {}",
                crate::util::format_cross_drive_link_error(&local.abs_path, &link_path, &e)
            )
        })?;
    }
    Ok(swarm_dir)
}

/// sha1 over the bencoded info dict (seed.rs parity). nf-core's
/// create_hybrid_torrent stores `info` as a pre-bencoded string
/// (`bencode_raw_string`), so the decoded value may be a string whose
/// contents are the info dict; a well-formed metainfo stores it as a dict.
fn torrent_infohash(bytes: &[u8]) -> Option<String> {
    let (decoded, spans) = nf_core::bencode::bdecode_spans(bytes).ok()?;
    let info = decoded.get("info")?;
    let info_bytes: Vec<u8> = match info {
        nf_core::bencode::BValue::Bytes(b) => b.clone(),
        _ => {
            let (_, (start, end)) = spans.iter().find(|(k, _)| k == "info")?;
            bytes[*start..*end].to_vec()
        }
    };
    let mut h = sha1::Sha1::new();
    h.update(&info_bytes);
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// find an existing *.torrent in the scan roots whose infohash matches.
fn find_existing_torrent(roots: &[ScanRoot], info_hash_hex: &str) -> Option<Vec<u8>> {
    let want = info_hash_hex.to_lowercase();
    for root in roots {
        let root_path = Path::new(&root.dir);
        let mut stack = vec![root_path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().and_then(|e| e.to_str()) != Some("torrent") {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&p) {
                    if torrent_infohash(&bytes).as_deref() == Some(want.as_str()) {
                        return Some(bytes);
                    }
                }
            }
        }
    }
    None
}

/// Check for a cached `<swarm_dir>/<infohash>.torrent` matching the event infohash.
fn find_cached_torrent(swarm_dir: &Path, info_hash_hex: &str) -> Option<Vec<u8>> {
    let want = info_hash_hex.to_lowercase();
    let cache = swarm_dir.join(format!("{want}.torrent"));
    let bytes = std::fs::read(&cache).ok()?;
    if torrent_infohash(&bytes).as_deref() == Some(want.as_str()) {
        Some(bytes)
    } else {
        None
    }
}

/// Rebuild the torrent from the staged symlink tree via `seed::match_torrent`
/// (handles Packing Standard v1.1, OpenFace, and libtorrent schedules in a
/// single streaming 1 MiB pass per unique piece length).
fn rebuild_torrent(
    swarm_dir: &Path,
    parsed: &nf_core::nip35::ParsedModelEvent,
) -> Result<Option<Vec<u8>>, String> {
    let (matched, _tried) =
        crate::seed::match_torrent(swarm_dir, parsed, &crate::seed::MatchOptions::default())?;
    Ok(matched.map(|m| m.torrent))
}

fn result_json(
    parsed: &nf_core::nip35::ParsedModelEvent,
    sources: &[String],
    staging_dir: Option<&Path>,
    status: &str,
    reason: Option<&str>,
) -> Value {
    let mut v = json!({
        "modelId": parsed.model_id,
        "type": parsed.model_type.as_str(),
        "infoHash": parsed.info_hash_hex,
        "eventId": parsed.event.id,
        "totalSize": parsed.total_size,
        "fileCount": parsed.files.len(),
        "sources": sources,
        "status": status,
    });
    if let Some(v2) = &parsed.info_hash_v2 {
        v["infoHashV2"] = json!(v2);
    }
    if let Some(dir) = staging_dir {
        v["stagingDir"] = json!(dir.to_string_lossy().to_string());
    }
    if let Some(reason) = reason {
        v["reason"] = json!(reason);
    }
    v
}

fn summary_json(roots: &[ScanRoot], summary: &ScanSummary, unique_hashes: u64) -> Value {
    json!({
        "rootsScanned": roots
            .iter()
            .map(|r| json!({"kind": r.kind, "dir": r.dir}))
            .collect::<Vec<_>>(),
        "filesVisited": summary.files_visited,
        "filesSizeMatched": summary.files_size_matched,
        "filesHashed": summary.files_hashed,
        "ollamaFastMatches": summary.ollama_fast_matches,
        "uniqueHashesFound": unique_hashes,
    })
}

/// A swarm ready to seed: staged symlink tree + torrent bytes.
struct ReadyToSeed {
    event: nf_core::nip35::ParsedModelEvent,
    staging_dir: PathBuf,
    // Torrent bytes are resolved and cached to <swarm_dir>/<infohash>.torrent
    // above; the field is never read afterwards, so it is underscore-prefixed
    // to silence the dead-field warning without changing behavior.
    _torrent: Vec<u8>,
    trackers: Vec<String>,
    fingerprint: String,
}

/// Stable fingerprint of a swarm's matched local files (`name:absPath:size|...`)
/// matching `apps/cli/src/cross-seed.ts` `fingerprintFor()`.
pub fn swarm_fingerprint(
    parsed: &nf_core::nip35::ParsedModelEvent,
    by_hash: &HashMap<String, LocalMatchedFile>,
) -> String {
    parsed
        .files
        .iter()
        .map(|f| {
            let local = f
                .sha256
                .as_ref()
                .and_then(|h| by_hash.get(&h.to_lowercase()));
            let abs = local
                .map(|l| l.abs_path.to_string_lossy().to_string())
                .unwrap_or_default();
            let sz = local.map(|l| l.size).unwrap_or(0);
            format!("{}:{abs}:{sz}", f.name)
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// One scan pass (scanOnce in cross-seed.ts:600-637): query events, filter,
/// scan local stores, match complete swarms, stage symlinks and resolve the
/// torrent bytes for non-dry runs.
#[allow(clippy::too_many_arguments)]
fn scan_once(
    input: &CrossSeedInput,
    roots: &[ScanRoot],
    transport: &dyn RelayTransport,
    staging_root: &Path,
    active: &HashSet<String>,
    file_hash_cache: &mut HashMap<String, String>,
    failed_swarm_fingerprints: &mut HashMap<String, String>,
) -> Res<(Value, Vec<Value>, Vec<ReadyToSeed>)> {
    let events = query_model_events(transport, &input.relays, json!({}), 30_000)?;
    let eligible = filter_eligible_events(events, input.model_type.as_deref(), input.filter.as_deref(), &input.authors)
        .into_iter()
        .filter(|e| !active.contains(&e.info_hash_hex.to_lowercase()))
        .collect::<Vec<_>>();

    let (by_hash, summary) = scan_local_stores_with_cache(roots, &eligible, Some(file_hash_cache));
    let unique_hashes = by_hash.len() as u64;
    let matched = match_complete_swarms(&eligible, &by_hash, input.limit);

    let scan_json = summary_json(roots, &summary, unique_hashes);
    let mut results: Vec<Value> = Vec::new();
    let mut ready: Vec<ReadyToSeed> = Vec::new();

    for (idx, sources) in matched {
        let parsed = &eligible[idx];
        let hash_key = parsed.info_hash_hex.to_lowercase();
        let fp = swarm_fingerprint(parsed, &by_hash);
        if failed_swarm_fingerprints.get(&hash_key).map(|s| s.as_str()) == Some(fp.as_str()) {
            continue;
        }
        if input.dry_run {
            results.push(result_json(parsed, &sources, None, "would-seed", None));
            continue;
        }
        // (d) stage the symlink tree under <stagingRoot>/<infohash>
        let swarm_dir = match stage_symlinks(staging_root, parsed, &by_hash) {
            Ok(d) => d,
            Err(e) => {
                failed_swarm_fingerprints.insert(hash_key, fp);
                results.push(result_json(parsed, &sources, None, "error", Some(&e)));
                continue;
            }
        };
        // torrent bytes: cached <swarm_dir>/<infohash>.torrent, existing .torrent in scan roots, else streaming rebuild via match_torrent
        let torrent = match find_cached_torrent(&swarm_dir, &parsed.info_hash_hex)
            .or_else(|| find_existing_torrent(roots, &parsed.info_hash_hex))
        {
            Some(bytes) => bytes,
            None => match rebuild_torrent(&swarm_dir, parsed) {
                Ok(Some(bytes)) => {
                    let cache = swarm_dir.join(format!("{}.torrent", parsed.info_hash_hex.to_lowercase()));
                    let _ = std::fs::write(&cache, &bytes);
                    bytes
                }
                Ok(None) => {
                    failed_swarm_fingerprints.insert(hash_key, fp);
                    results.push(result_json(
                        parsed,
                        &sources,
                        Some(&swarm_dir),
                        "mismatch",
                        Some("rebuilt torrent infohash did not match event (non-default piece length or torrent name)"),
                    ));
                    continue;
                }
                Err(e) => {
                    failed_swarm_fingerprints.insert(hash_key, fp);
                    results.push(result_json(parsed, &sources, Some(&swarm_dir), "error", Some(&e)));
                    continue;
                }
            },
        };
        // trackers: dedupe(event trackers ++ --tracker)
        let mut trackers: Vec<String> = Vec::new();
        for t in parsed.trackers.iter().chain(input.trackers.iter()) {
            if !trackers.contains(t) {
                trackers.push(t.clone());
            }
        }
        results.push(result_json(parsed, &sources, Some(&swarm_dir), "seeding", None));
        ready.push(ReadyToSeed {
            event: nf_core::nip35::parse_model_event(&parsed.event).expect("event parsed once"),
            staging_dir: swarm_dir,
            _torrent: torrent,
            trackers,
            fingerprint: fp,
        });
    }
    Ok((scan_json, results, ready))
}

fn set_result_error(results: &mut [Value], info_hash_hex: &str, reason: &str) {
    let key = info_hash_hex.to_lowercase();
    for r in results.iter_mut() {
        if r.get("infoHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase())
            .as_deref()
            == Some(key.as_str())
        {
            r["status"] = json!("error");
            r["reason"] = json!(reason);
        }
    }
}

/// startBatch (cross-seed.ts:663-675): verify every staged file against the
/// event's sha256 tag (parity of session.complete — "missing/corrupt pieces"
/// error) and start the disk-based seeding session under the engine-wide
/// aggregate throttle.
#[allow(clippy::too_many_arguments)]
fn start_batch(
    engine: &Engine,
    sessions: &mut Vec<crate::engine::SeedHandle>,
    ready: Vec<ReadyToSeed>,
    results: &mut [Value],
    active: &mut HashSet<String>,
    failed_swarm_fingerprints: &mut HashMap<String, String>,
    relays: &[String],
) -> usize {
    let mut added = 0usize;
    for item in ready {
        let key = item.event.info_hash_hex.to_lowercase();
        if active.contains(&key) {
            continue;
        }
        // verify every staged file against the event's sha256 tag
        let mut missing = 0usize;
        for f in &item.event.files {
            let Some(expected) = f.sha256.as_ref().map(|h| h.to_lowercase()) else {
                missing += 1;
                continue;
            };
            let Some(path) = crate::download::safe_join(&item.staging_dir, &f.name) else {
                missing += 1;
                continue;
            };
            match sha256_file(&path) {
                Ok(d) if d == expected => {}
                _ => missing += 1,
            }
        }
        if missing > 0 {
            failed_swarm_fingerprints.insert(key.clone(), item.fingerprint);
            set_result_error(
                results,
                &key,
                &format!(
                    "{missing} missing/corrupt piece(s) in {}",
                    item.staging_dir.display()
                ),
            );
            continue;
        }
        let files: Vec<crate::engine::P2pFile> = item
            .event
            .files
            .iter()
            .map(|f| crate::engine::P2pFile {
                name: f.name.clone(),
                size: f.size,
                sha256: f.sha256.clone().unwrap_or_default(),
            })
            .collect();
        let paths: Vec<PathBuf> = item
            .event
            .files
            .iter()
            .map(|f| {
                crate::download::safe_join(&item.staging_dir, &f.name)
                    .unwrap_or_else(|| item.staging_dir.join(&f.name))
            })
            .collect();
        // Use real librqbit for public swarms; keep loopback wire for 127.0.0.1 unit tests.
        let handle = if !crate::rqbit_engine::is_loopback_test_mode(
            &item.event.trackers,
            relays,
            engine.opts.dht,
        ) && !item._torrent.is_empty()
        {
            engine.start_seed_rqbit(
                &key,
                item._torrent.clone(),
                &item.staging_dir,
                item.event.trackers.clone(),
            )
        } else {
            let base = engine.opts.torrent_port.unwrap_or(0);
            let mut port = base.wrapping_add(sessions.len() as u32) as u16;
            let mut h = engine.start_seed_dir(&key, &files, &paths, port);
            if h.is_err() && port != 0 {
                port = 0;
                h = engine.start_seed_dir(&key, &files, &paths, port);
            }
            h
        };
        match handle {
            Ok(h) => {
                active.insert(key);
                sessions.push(h);
                added += 1;
            }
            Err(e) => {
                failed_swarm_fingerprints.insert(key.clone(), item.fingerprint);
                set_result_error(results, &key, &e);
            }
        }
    }
    added
}

/// Phase 1+2 session handle produced by `cross_seed_launch`.
///
/// Pledge starts the cross-seed daemon immediately (pledge.ts:708-727) and
/// asks it to adopt each newly verified rescue model as soon as it lands
/// instead of waiting for the full batch; the daemon's watch/daemon loop
/// runs later via `watch_loop` (pledge.ts:794).
pub struct CrossSeedSession {
    input: CrossSeedInput,
    roots: Vec<ScanRoot>,
    staging_root: PathBuf,
    started: Instant,
    /// None on degraded early-return paths (no engine, dry-run, empty roots).
    engine: Option<Engine>,
    sessions: Vec<crate::engine::SeedHandle>,
    results: Vec<Value>,
    active: HashSet<String>,
    /// Persistent stat-keyed `(dev, ino, size, mtime_ms)` SHA-256 cache across watch rescans.
    file_hash_cache: HashMap<String, String>,
    /// Memoized permanently-mismatched/failing swarm fingerprints across watch rescans.
    failed_swarm_fingerprints: HashMap<String, String>,
    next_rescan: Option<Instant>,
    pending_rescan: bool,
    /// true when `cross_seed_launch` already emitted its JSON and there is
    /// no watch loop to run (roots empty, dry-run/empty+no-watch, engine
    /// unavailable).
    done: bool,
    done_code: i32,
}

impl CrossSeedSession {
    /// Pledge asks the running daemon to rescan/adopt right now
    /// (pledge.ts:756-760, rescanHolder.pending).
    pub fn request_adoption(&mut self) {
        self.pending_rescan = true;
    }

    /// True once per request_adoption(); consumed by the watch loop. the
    /// single-threaded 50ms watch loop is the queue, so the TS
    /// scanning/rescanQueued serialization is unnecessary.
    pub fn should_rescan_now(&mut self) -> bool {
        if self.pending_rescan {
            self.pending_rescan = false;
            true
        } else {
            false
        }
    }

    pub fn seeding_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn results_snapshot(&self) -> Vec<Value> {
        self.results.clone()
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Phase 2: the watch/daemon rescan loop (cross-seed.ts:709-772) plus
    /// an immediate-rescan branch fed by `request_adoption`; emits the
    /// watch-adopted lines and the final {ok,seeded,swarms,uploaded,ms}
    /// line. No-op returning the launch's exit code on degraded session.
    pub fn watch_loop(&mut self, transport: &dyn RelayTransport, out: &mut dyn Write) -> Res<i32> {
        let never_stop = std::sync::atomic::AtomicBool::new(false);
        self.watch_loop_until(transport, out, &never_stop, |_, _| {})
    }

    /// Same as `watch_loop`, but exits cleanly when `stop` becomes true and
    /// invokes `on_stats(seeding_count, total_uploaded_bytes)` periodically.
    pub fn watch_loop_until<F>(
        &mut self,
        transport: &dyn RelayTransport,
        out: &mut dyn Write,
        stop: &std::sync::atomic::AtomicBool,
        mut on_stats: F,
    ) -> Res<i32>
    where
        F: FnMut(usize, u64),
    {
        if self.done {
            return Ok(self.done_code);
        }
        // move the live state out of self so the loop can borrow it freely
        let engine = match self.engine.take() {
            Some(e) => e,
            None => return Ok(0),
        };
        let mut sessions = std::mem::take(&mut self.sessions);
        let mut results = std::mem::take(&mut self.results);
        let mut active = std::mem::take(&mut self.active);
        let mut file_hash_cache = std::mem::take(&mut self.file_hash_cache);
        let mut failed_swarm_fingerprints = std::mem::take(&mut self.failed_swarm_fingerprints);
        let started = self.started;
        let mut last_stats_tick = Instant::now() - Duration::from_secs(10);

        loop {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            if last_stats_tick.elapsed() >= Duration::from_secs(2) {
                let up: u64 = sessions.iter().map(|s| s.uploaded()).sum();
                on_stats(sessions.len(), up);
                last_stats_tick = Instant::now();
            }
            let resscan_now = self.should_rescan_now();
            if let Some(policy) = &self.input.policy {
                if let Some(t) = policy.time_ms {
                    if started.elapsed() >= Duration::from_millis(t) {
                        break;
                    }
                }
                if let Some(r) = policy.ratio {
                    let total: u64 = sessions.iter().map(|s| s.total_size).sum();
                    let up: u64 = sessions.iter().map(|s| s.uploaded()).sum();
                    if total > 0 && (up as f64) / (total.max(1) as f64) >= r {
                        break;
                    }
                }
            }
            if resscan_now {
                // pledge adoption: rescan + adopt right now (pledge.ts:756-760)
                let interval = self.input.watch_interval_ms.unwrap_or(0);
                if let Ok((_, mut next_results, next_ready)) = scan_once(
                    &self.input,
                    &self.roots,
                    transport,
                    &self.staging_root,
                    &active,
                    &mut file_hash_cache,
                    &mut failed_swarm_fingerprints,
                ) {
                    let added = start_batch(
                        &engine,
                        &mut sessions,
                        next_ready,
                        &mut next_results,
                        &mut active,
                        &mut failed_swarm_fingerprints,
                        &self.input.relays,
                    );
                    if added > 0 {
                        write_json_compact(
                            out,
                            &json!({
                                "ok": true,
                                "event": "watch-adopted",
                                "added": added,
                                "seedingCount": sessions.len(),
                                "results": next_results,
                            }),
                        );
                    }
                }
                self.next_rescan = Some(Instant::now() + Duration::from_millis(interval));
            }
            if let Some(next) = self.next_rescan {
                if Instant::now() >= next {
                    let interval = self.input.watch_interval_ms.unwrap_or(0);
                    self.next_rescan = Some(Instant::now() + Duration::from_millis(interval));
                    if let Ok((_, mut next_results, next_ready)) = scan_once(
                        &self.input,
                        &self.roots,
                        transport,
                        &self.staging_root,
                        &active,
                        &mut file_hash_cache,
                        &mut failed_swarm_fingerprints,
                    ) {
                        let added = start_batch(
                            &engine,
                            &mut sessions,
                            next_ready,
                            &mut next_results,
                            &mut active,
                            &mut failed_swarm_fingerprints,
                            &self.input.relays,
                        );
                        if added > 0 {
                            write_json_compact(
                                out,
                                &json!({
                                    "ok": true,
                                    "event": "watch-adopted",
                                    "added": added,
                                    "seedingCount": sessions.len(),
                                    "results": next_results,
                                }),
                            );
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = &mut results;
        self.file_hash_cache = file_hash_cache;
        self.failed_swarm_fingerprints = failed_swarm_fingerprints;

        let swarms = sessions.len();
        let mut total_uploaded = 0u64;
        for s in sessions.iter() {
            total_uploaded += s.uploaded();
            s.stop();
        }
        for s in sessions {
            let _ = s.join();
        }
        write_json_compact(
            out,
            &json!({
                "ok": true,
                "seeded": true,
                "swarms": swarms,
                "uploaded": total_uploaded,
                "ms": started.elapsed().as_millis() as u64,
            }),
        );
        Ok(0)
    }
}

/// Phase 1: launch the unified rate-limited cross-seed daemon — scan, match,
/// start seeders and emit the initial JSON — and return the session whose
/// `watch_loop` runs the watch/daemon loop later (pledge.ts:708-727 starts
/// the daemon BEFORE the pull loop).
pub fn cross_seed_launch(
    input: &CrossSeedInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<CrossSeedSession> {
    let staging_root = PathBuf::from(
        input
            .staging_dir
            .clone()
            .unwrap_or_else(default_staging_root),
    );
    let started = Instant::now();
    let roots = build_scan_roots(input);
    if roots.is_empty() {
        // no local model stores found (cross-seed.ts:481-497), exit 0
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "rootsScanned": [],
                "matchedCount": 0,
                "seedingCount": 0,
                "results": [],
                "message": "no local model stores found; pass --dir <path> to scan custom folders",
            }),
        );
        return Ok(CrossSeedSession {
            input: input.clone(),
            roots,
            staging_root,
            started,
            engine: None,
            sessions: Vec::new(),
            results: Vec::new(),
            active: HashSet::new(),
            file_hash_cache: HashMap::new(),
            failed_swarm_fingerprints: HashMap::new(),
            next_rescan: None,
            pending_rescan: false,
            done: true,
            done_code: 0,
        });
    }

    let mut active: HashSet<String> = HashSet::new();
    let mut file_hash_cache: HashMap<String, String> = HashMap::new();
    let mut failed_swarm_fingerprints: HashMap<String, String> = HashMap::new();
    let (scan_json, mut results, ready) = scan_once(
        input,
        &roots,
        transport,
        &staging_root,
        &active,
        &mut file_hash_cache,
        &mut failed_swarm_fingerprints,
    )?;

    if input.dry_run || (ready.is_empty() && input.watch_interval_ms.is_none()) {
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "dryRun": input.dry_run,
                "stagingRoot": staging_root.to_string_lossy().to_string(),
                "scan": scan_json,
                "matchedCount": results.len(),
                "seedingCount": 0,
                "results": results,
            }),
        );
        return Ok(CrossSeedSession {
            input: input.clone(),
            roots,
            staging_root,
            started,
            engine: None,
            sessions: Vec::new(),
            results,
            active,
            file_hash_cache,
            failed_swarm_fingerprints,
            next_rescan: None,
            pending_rescan: false,
            done: true,
            done_code: 0,
        });
    }

    // real seeding needs the engine
    let engine = match load_engine(&input.engine_options) {
        Ok(engine) => engine,
        Err(err) => {
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "error": format!("torrent engine unavailable: {err}"),
                    "scan": scan_json,
                    "results": results,
                }),
            );
            return Ok(CrossSeedSession {
                input: input.clone(),
                roots,
                staging_root,
                started,
                engine: None,
                sessions: Vec::new(),
                results,
                active,
                file_hash_cache,
                failed_swarm_fingerprints,
                next_rescan: None,
                pending_rescan: false,
                done: true,
                done_code: 1,
            });
        }
    };

    let mut sessions: Vec<crate::engine::SeedHandle> = Vec::new();
    let had_trackers = ready.iter().any(|r| !r.trackers.is_empty());
    start_batch(
        &engine,
        &mut sessions,
        ready,
        &mut results,
        &mut active,
        &mut failed_swarm_fingerprints,
        &input.relays,
    );

    // transports: parity of webtorrent.ts:108-114
    let mut transports = vec!["tcp".to_string()];
    if engine.opts.dht {
        transports.push("dht".to_string());
    }
    if had_trackers {
        transports.push("trackers".to_string());
    }

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "stagingRoot": staging_root.to_string_lossy().to_string(),
            "watchIntervalMs": input.watch_interval_ms,
            "scan": scan_json,
            "matchedCount": results.len(),
            "seedingCount": sessions.len(),
            "engine": "webtorrent",
            "transports": transports,
            "results": results,
        }),
    );

    if sessions.is_empty() && input.watch_interval_ms.is_none() {
        return Ok(CrossSeedSession {
            input: input.clone(),
            roots,
            staging_root,
            started,
            engine: None,
            sessions,
            results,
            active,
            file_hash_cache,
            failed_swarm_fingerprints,
            next_rescan: None,
            pending_rescan: false,
            done: true,
            done_code: 0,
        });
    }

    let next_rescan = input
        .watch_interval_ms
        .map(|iv| Instant::now() + Duration::from_millis(iv));
    Ok(CrossSeedSession {
        input: input.clone(),
        roots,
        staging_root,
        started,
        engine: Some(engine),
        sessions,
        results,
        active,
        file_hash_cache,
        failed_swarm_fingerprints,
        next_rescan,
        pending_rescan: false,
        done: false,
        done_code: 0,
    })
}

pub fn run_cross_seed(
    input: &CrossSeedInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let mut session = cross_seed_launch(input, transport, out)?;
    session.watch_loop(transport, out)
}
