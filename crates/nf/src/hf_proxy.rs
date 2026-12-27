//! Local Hugging Face Hub-compatible `HF_ENDPOINT` proxy (`nf serve` / `nf hf-proxy`).
//!
//! Rust parity of `apps/cli/src/hf-proxy.ts`.
//!
//!   nf serve [--port 8765] [--host 127.0.0.1] [--cache-dir ~/.cache/nostrface/hf-proxy]
//!            [--no-p2p] [--no-upstream] [--upstream https://huggingface.co] [--relay ws://...]
//!
//!   export HF_ENDPOINT=http://127.0.0.1:8765
//!   python -c 'from transformers import AutoModel; AutoModel.from_pretrained("...")'
//!
//! Resolves models AND datasets dynamically from Nostr kind-2003 relays:
//!   - GET  /health (or /healthz)
//!   - GET  /api/{models|datasets}/{repo}[/revision/{rev}]
//!   - GET  /api/{models|datasets}/{repo}/tree/{rev}[/{subdir}]
//!   - HEAD /[datasets/|models/]{repo}/resolve/{rev}/{path}
//!   - GET  /[datasets/|models/]{repo}/resolve/{rev}/{path}  (200 + 206 Range)

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use nf_core::nip35::{ModelType, ParsedModelEvent, WebSeed};
use serde_json::{json, Value};

use crate::cli::Res;
use crate::download::{download_file_http_sized, ipfs_fallback_webseeds, safe_join, web_seed_file_urls};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::{write_json_pretty, EngineOptions};

pub const DEFAULT_UPSTREAM: &str = "https://huggingface.co";
pub const DEFAULT_HF_PROXY_PORT: u16 = 8765;

#[derive(Clone)]
pub struct HfProxyOptions {
    pub host: String,
    pub port: u16,
    pub relays: Vec<String>,
    pub cache_dir: Option<PathBuf>,
    /// Trusted publisher pubkeys (hex or npub); empty = any
    pub authors: Vec<String>,
    /// Attempt BitTorrent P2P single-file fetch before WebSeed/IPFS fallback (default true)
    pub p2p: bool,
    /// Peer/metadata timeout for P2P fetch in ms (default 10000)
    pub peer_timeout_ms: u64,
    /// Stall timeout for P2P fetch in ms (default 30000)
    pub stall_timeout_ms: u64,
    /// Forward unindexed repos to upstream Hugging Face (default true)
    pub upstream_fallback: bool,
    /// Upstream HF base URL (default https://huggingface.co)
    pub upstream_base: String,
    /// Relay catalog cache TTL in ms (default 30000)
    pub cache_ttl_ms: u64,
    /// Serve the embedded local web UI at `/` and `/ui` plus `/api/local/*` (default false)
    pub ui_enabled: bool,
    /// Automatically open the user's browser to `/ui` on startup (default false)
    pub open_browser: bool,
    /// Optional embedded local SQLite relay `(port, lan)` to start automatically with `nf ui`
    pub local_relay_autostart: Option<(u16, bool)>,
    pub engine_options: EngineOptions,
}

impl Default for HfProxyOptions {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: DEFAULT_HF_PROXY_PORT,
            relays: Vec::new(),
            cache_dir: None,
            authors: Vec::new(),
            p2p: true,
            peer_timeout_ms: 10_000,
            stall_timeout_ms: 30_000,
            upstream_fallback: true,
            upstream_base: DEFAULT_UPSTREAM.to_string(),
            cache_ttl_ms: 30_000,
            ui_enabled: false,
            open_browser: false,
            local_relay_autostart: None,
            engine_options: EngineOptions {
                dht: true,
                ..Default::default()
            },
        }
    }
}

pub fn default_hf_proxy_cache_dir() -> PathBuf {
    crate::util::user_cache_dir(None)
        .join("nostrface")
        .join("hf-proxy")
}

pub fn hf_endpoint_usage_hint(url: &str, is_windows: bool) -> String {
    if is_windows {
        format!("$env:HF_ENDPOINT=\"{url}\"")
    } else {
        format!("export HF_ENDPOINT={url}")
    }
}

fn is_loopback_bind(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

fn is_allowed_host_header(host_header: Option<&str>) -> bool {
    let Some(h) = host_header else { return true };
    let trimmed = h.trim().to_ascii_lowercase();
    if trimmed.starts_with("[::1]") {
        return true;
    }
    let bare = trimmed.split(':').next().unwrap_or("");
    matches!(bare, "127.0.0.1" | "localhost" | "::1")
}

fn is_allowed_origin(headers: &HashMap<String, String>) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let Some(origin) = headers.get("origin") else {
        return true;
    };
    let o = origin.trim();
    if o.is_empty() {
        return true;
    }
    let rest = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if authority.starts_with("[::1]") {
        return true;
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn is_strict_infohash(h: &str) -> bool {
    (h.len() == 40 || h.len() == 64) && h.bytes().all(|b| b.is_ascii_hexdigit())
}

fn content_type_for_path(file_path: &str) -> &'static str {
    let lower = file_path.to_ascii_lowercase();
    if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".md") || lower.ends_with(".txt") || lower.ends_with(".py") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// Percent-decode a single URL path segment strictly (rejects malformed `%XX` and invalid UTF-8).
fn decode_uri_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// True when any path segment decodes to `.`, `..`, contains `/`, `\`, `\0`, or fails percent-decoding.
pub fn has_unsafe_path_segment(pathname: &str) -> bool {
    for raw in pathname.split('/').filter(|s| !s.is_empty()) {
        match decode_uri_segment(raw) {
            None => return true,
            Some(d) => {
                if d == "."
                    || d == ".."
                    || d.contains('/')
                    || d.contains('\\')
                    || d.contains('\0')
                {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRoute {
    Health,
    RepoInfo {
        repo_type: ModelType,
        repo_id: String,
        revision: Option<String>,
    },
    Tree {
        repo_type: ModelType,
        repo_id: String,
        revision: String,
        subdir: String,
    },
    Resolve {
        repo_type: ModelType,
        repo_id: String,
        revision: String,
        file_path: String,
    },
}

/// Parse incoming Hugging Face Hub URL paths into structured routes.
/// Rejects any path traversal segment (`.`, `..`, `/`, `\`, `\0`) or bad percent-encoding.
pub fn parse_hf_proxy_path(pathname: &str) -> Option<ParsedRoute> {
    if pathname == "/health" || pathname == "/healthz" {
        return Some(ParsedRoute::Health);
    }

    let mut segs: Vec<String> = Vec::new();
    for raw in pathname.split('/').filter(|s| !s.is_empty()) {
        let d = decode_uri_segment(raw)?;
        if d == "." || d == ".." || d.contains('/') || d.contains('\\') || d.contains('\0') {
            return None;
        }
        segs.push(d);
    }
    if segs.is_empty() {
        return None;
    }

    // /api/{models|datasets}/{org}/{repo}[/revision/{rev} | /tree/{rev}[/{subdir...}]]
    if segs[0] == "api" && segs.len() >= 2 && (segs[1] == "models" || segs[1] == "datasets") {
        let repo_type = if segs[1] == "datasets" {
            ModelType::Dataset
        } else {
            ModelType::Model
        };
        let rest = &segs[2..];
        let tree_idx = rest.iter().position(|s| s == "tree");
        let rev_idx = rest.iter().position(|s| s == "revision");

        if let Some(ti) = tree_idx {
            if ti >= 1 && rest.len() > ti + 1 {
                let repo_id = rest[..ti].join("/");
                let revision = rest[ti + 1].clone();
                let subdir = rest[ti + 2..].join("/");
                return Some(ParsedRoute::Tree {
                    repo_type,
                    repo_id,
                    revision,
                    subdir,
                });
            }
        }
        if let Some(ri) = rev_idx {
            if ri >= 1 && rest.len() == ri + 2 {
                let repo_id = rest[..ri].join("/");
                return Some(ParsedRoute::RepoInfo {
                    repo_type,
                    repo_id,
                    revision: Some(rest[ri + 1].clone()),
                });
            }
        }
        if rest.len() == 1 || rest.len() == 2 {
            return Some(ParsedRoute::RepoInfo {
                repo_type,
                repo_id: rest.join("/"),
                revision: None,
            });
        }
        return None;
    }

    // /[datasets/|models/]{org}/{repo}/resolve/{rev}/{filePath...}
    let (repo_type, offset) = if segs[0] == "datasets" {
        (ModelType::Dataset, 1usize)
    } else if segs[0] == "models" {
        (ModelType::Model, 1usize)
    } else {
        (ModelType::Model, 0usize)
    };
    let rest = &segs[offset..];
    if let Some(ri) = rest.iter().position(|s| s == "resolve") {
        if ri >= 1 && rest.len() >= ri + 3 {
            let repo_id = rest[..ri].join("/");
            let revision = rest[ri + 1].clone();
            let file_path = rest[ri + 2..].join("/");
            return Some(ParsedRoute::Resolve {
                repo_type,
                repo_id,
                revision,
                file_path,
            });
        }
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeResult {
    None,
    Range { start: u64, end: u64 },
    Unsatisfiable,
}

/// Parse a single HTTP `Range: bytes=...` header (RFC 9110).
pub fn parse_byte_range(range_header: Option<&str>, total_size: u64) -> ByteRangeResult {
    let Some(raw) = range_header else {
        return ByteRangeResult::None;
    };
    let trimmed = raw.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return ByteRangeResult::None;
    }
    let spec = trimmed[6..].trim();
    if spec.contains(',') {
        return ByteRangeResult::Unsatisfiable;
    }
    let Some((a_raw, b_raw)) = spec.split_once('-') else {
        return ByteRangeResult::Unsatisfiable;
    };
    let a = a_raw.trim();
    let b = b_raw.trim();
    if total_size == 0 {
        return ByteRangeResult::Unsatisfiable;
    }

    if a.is_empty() && !b.is_empty() {
        let Ok(suffix) = b.parse::<u64>() else {
            return ByteRangeResult::Unsatisfiable;
        };
        if suffix == 0 {
            return ByteRangeResult::Unsatisfiable;
        }
        let len = suffix.min(total_size);
        return ByteRangeResult::Range {
            start: total_size - len,
            end: total_size - 1,
        };
    }

    let Ok(start) = a.parse::<u64>() else {
        return ByteRangeResult::Unsatisfiable;
    };
    let end = if b.is_empty() {
        total_size - 1
    } else {
        match b.parse::<u64>() {
            Ok(v) => v,
            Err(_) => return ByteRangeResult::Unsatisfiable,
        }
    };
    if end < start || start >= total_size {
        return ByteRangeResult::Unsatisfiable;
    }
    ByteRangeResult::Range {
        start,
        end: end.min(total_size - 1),
    }
}

/// Pick the best matching event for `(repo_type, repo_id, revision)`.
pub fn select_proxy_event<'a>(
    events: &'a [ParsedModelEvent],
    repo_type: ModelType,
    repo_id: &str,
    revision: Option<&str>,
    authors: &[String],
) -> Option<&'a ParsedModelEvent> {
    let want_id = repo_id.to_ascii_lowercase();
    let author_set: HashSet<String> = authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();

    let mut matches: Vec<&ParsedModelEvent> = events
        .iter()
        .filter(|e| {
            e.model_type == repo_type
                && e.model_id.to_ascii_lowercase() == want_id
                && (author_set.is_empty()
                    || author_set.contains(&e.event.pubkey.to_ascii_lowercase()))
        })
        .collect();
    if matches.is_empty() {
        return None;
    }

    if let Some(rev) = revision.map(|r| r.trim().to_ascii_lowercase()) {
        if !rev.is_empty() && rev != "main" && rev != "master" {
            let exact: Vec<&ParsedModelEvent> = matches
                .into_iter()
                .filter(|e| {
                    e.revision
                        .as_ref()
                        .map(|r| r.to_ascii_lowercase().starts_with(&rev))
                        .unwrap_or(false)
                        || e.info_hash_hex.to_ascii_lowercase().starts_with(&rev)
                })
                .collect();
            if exact.is_empty() {
                return None;
            }
            matches = exact;
        }
    }

    // Prefer official NostrFace publisher (when no explicit allowlist), then
    // events with SHA-256 file hashes published, then newest timestamp.
    matches.sort_by(|a, b| {
        if author_set.is_empty() {
            let a_trusted = a
                .event
                .pubkey
                .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
            let b_trusted = b
                .event
                .pubkey
                .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
            if a_trusted != b_trusted {
                return b_trusted.cmp(&a_trusted);
            }
        }
        let a_has = a.files.iter().any(|f| f.sha256.is_some());
        let b_has = b.files.iter().any(|f| f.sha256.is_some());
        b_has
            .cmp(&a_has)
            .then_with(|| b.event.created_at.cmp(&a.event.created_at))
    });
    matches.into_iter().next()
}

/// Synthesize Hugging Face Hub `/api/{models|datasets}/{id}` JSON from a signed kind-2003 event.
pub fn build_hf_repo_info_json(ev: &ParsedModelEvent) -> Value {
    let sha = ev.revision.as_deref().unwrap_or(&ev.info_hash_hex);
    let mut tags: Vec<String> = Vec::new();
    let mut push_tag = |t: String| {
        if !tags.iter().any(|x| x == &t) {
            tags.push(t);
        }
    };
    for f in &ev.formats {
        push_tag(f.clone());
    }
    for c in &ev.categories {
        push_tag(c.clone());
    }
    if let Some(l) = &ev.license {
        push_tag(format!("license:{l}"));
    }
    if let Some(a) = &ev.architecture {
        push_tag(a.clone());
    }

    let siblings: Vec<Value> = ev
        .files
        .iter()
        .map(|f| {
            let mut m = serde_json::Map::new();
            m.insert("rfilename".into(), json!(f.name));
            m.insert("size".into(), json!(f.size));
            if let Some(s) = &f.sha256 {
                m.insert("blobId".into(), json!(s));
                m.insert(
                    "lfs".into(),
                    json!({
                        "sha256": s,
                        "size": f.size,
                        "pointerSize": 135,
                    }),
                );
            }
            Value::Object(m)
        })
        .collect();

    let mut nf_meta = serde_json::Map::new();
    nf_meta.insert("eventId".into(), json!(ev.event.id));
    nf_meta.insert("pubkey".into(), json!(ev.event.pubkey));
    nf_meta.insert("infoHash".into(), json!(ev.info_hash_hex));
    if let Some(v2) = &ev.info_hash_v2 {
        nf_meta.insert("infoHashV2".into(), json!(v2));
    }

    let mut out = serde_json::Map::new();
    out.insert("id".into(), json!(ev.model_id));
    if ev.model_type == ModelType::Model {
        out.insert("modelId".into(), json!(ev.model_id));
    }
    out.insert("sha".into(), json!(sha));
    out.insert("private".into(), json!(false));
    out.insert("gated".into(), json!(false));
    out.insert("disabled".into(), json!(false));
    out.insert("tags".into(), json!(tags));
    out.insert("siblings".into(), json!(siblings));
    out.insert("nostrface".into(), Value::Object(nf_meta));
    Value::Object(out)
}

/// Synthesize Hugging Face Hub `/api/{models|datasets}/{id}/tree/{rev}[/{dir}]` JSON.
pub fn build_hf_tree_json(ev: &ParsedModelEvent, subdir: &str, recursive: bool) -> Value {
    let prefix = subdir.trim_matches('/');
    let prefix_slash = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    let mut out: Vec<Value> = Vec::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();

    for f in &ev.files {
        let clean = f.name.trim_start_matches('/');
        if !prefix_slash.is_empty() && !clean.starts_with(&prefix_slash) {
            continue;
        }
        let rel = if prefix_slash.is_empty() {
            clean
        } else {
            &clean[prefix_slash.len()..]
        };
        if rel.is_empty() {
            continue;
        }
        if !recursive {
            if let Some(slash) = rel.find('/') {
                let dir_name = &rel[..slash];
                let dir_path = if prefix.is_empty() {
                    dir_name.to_string()
                } else {
                    format!("{prefix}/{dir_name}")
                };
                if seen_dirs.insert(dir_path.clone()) {
                    out.push(json!({"type": "directory", "path": dir_path}));
                }
                continue;
            }
        }
        let mut m = serde_json::Map::new();
        m.insert("type".into(), json!("file"));
        m.insert("path".into(), json!(clean));
        m.insert("size".into(), json!(f.size));
        m.insert("oid".into(), json!(f.sha256.as_deref().unwrap_or(&ev.info_hash_hex)));
        if let Some(s) = &f.sha256 {
            m.insert(
                "lfs".into(),
                json!({
                    "oid": s,
                    "size": f.size,
                    "pointerSize": 135,
                }),
            );
        }
        out.push(Value::Object(m));
    }
    Value::Array(out)
}

pub type EventLoader = Arc<dyn Fn() -> Result<Vec<ParsedModelEvent>, String> + Send + Sync>;

struct CachedCatalog {
    events: Vec<ParsedModelEvent>,
    fetched_at: Option<Instant>,
}

struct InFlightSlot {
    done: bool,
    result: Option<Result<(PathBuf, &'static str), String>>,
}

struct ProxyState {
    opts: HfProxyOptions,
    relays: Arc<Mutex<Vec<String>>>,
    cache_dir: PathBuf,
    upstream_base: String,
    loader: EventLoader,
    catalog: Mutex<CachedCatalog>,
    in_flight: Mutex<HashMap<String, Arc<(Mutex<InFlightSlot>, Condvar)>>>,
    ui: Option<Arc<crate::ui::UiState>>,
}

impl ProxyState {
    fn get_events_cached_only(&self) -> Vec<ParsedModelEvent> {
        self.catalog.lock().unwrap().events.clone()
    }

    fn get_events(&self) -> Result<Vec<ParsedModelEvent>, String> {
        {
            let guard = self.catalog.lock().unwrap();
            if let Some(ts) = guard.fetched_at {
                if !guard.events.is_empty()
                    && ts.elapsed() < Duration::from_millis(self.opts.cache_ttl_ms)
                {
                    return Ok(guard.events.clone());
                }
            }
        }
        let fresh = (self.loader)()?;
        let mut guard = self.catalog.lock().unwrap();
        guard.events = fresh.clone();
        guard.fetched_at = Some(Instant::now());
        Ok(fresh)
    }

    fn ensure_verified_file(
        &self,
        ev: &ParsedModelEvent,
        file_name: &str,
    ) -> Result<(PathBuf, &'static str), String> {
        let file_entry = ev
            .files
            .iter()
            .find(|f| f.name == file_name)
            .ok_or_else(|| format!("file {file_name} not listed in event"))?;
        if !is_strict_infohash(&ev.info_hash_hex) {
            return Err(format!("invalid infohash: {}", ev.info_hash_hex));
        }
        if file_entry.sha256.is_none() {
            return Err(format!(
                "refusing to serve {} without a published SHA-256 hash",
                file_entry.name
            ));
        }
        let model_dir = self.cache_dir.join(ev.info_hash_hex.to_lowercase());
        let dest = safe_join(&model_dir, &file_entry.name)
            .ok_or_else(|| format!("unsafe file path: {}", file_entry.name))?;

        let flight_key = format!("{}:{}", ev.info_hash_hex.to_lowercase(), file_entry.name);
        let (slot, is_owner) = {
            let mut map = self.in_flight.lock().unwrap();
            if let Some(existing) = map.get(&flight_key) {
                (Arc::clone(existing), false)
            } else {
                let s = Arc::new((
                    Mutex::new(InFlightSlot {
                        done: false,
                        result: None,
                    }),
                    Condvar::new(),
                ));
                map.insert(flight_key.clone(), Arc::clone(&s));
                (s, true)
            }
        };

        if !is_owner {
            let (lock, cvar) = &*slot;
            let mut g = lock.lock().unwrap();
            while !g.done {
                g = cvar.wait(g).unwrap();
            }
            return g
                .result
                .clone()
                .unwrap_or_else(|| Err("single-flight result missing".into()));
        }

        let res = self.fetch_and_verify_file(ev, file_entry, &model_dir, &dest);

        {
            let mut map = self.in_flight.lock().unwrap();
            map.remove(&flight_key);
        }
        {
            let (lock, cvar) = &*slot;
            let mut g = lock.lock().unwrap();
            g.result = Some(res.clone());
            g.done = true;
            cvar.notify_all();
        }
        res
    }

    fn fetch_and_verify_file(
        &self,
        ev: &ParsedModelEvent,
        file_entry: &nf_core::nip35::ParsedModelFile,
        model_dir: &Path,
        dest: &Path,
    ) -> Result<(PathBuf, &'static str), String> {
        let expected = file_entry.sha256.as_deref().ok_or_else(|| {
            format!(
                "refusing to serve {} without a published SHA-256 hash",
                file_entry.name
            )
        })?;
        // 1. Check local cache first (re-verify SHA-256 against signed event)
        if let Ok(st) = std::fs::metadata(dest) {
            if st.is_file() && st.len() == file_entry.size {
                if let Ok(actual) =
                    nf_core::verify::sha256_file(dest.to_string_lossy().as_ref())
                {
                    if actual.eq_ignore_ascii_case(expected) {
                        return Ok((dest.to_path_buf(), "cache"));
                    }
                }
            }
        }

        std::fs::create_dir_all(model_dir)
            .map_err(|e| format!("mkdir {}: {e}", model_dir.display()))?;

        // 2. Try BEP-47/52 single-file P2P fetch first via librqbit
        let has_v1 = ev.info_hash_hex.len() == 40
            && ev.info_hash_hex.bytes().all(|b| b.is_ascii_hexdigit());
        if self.opts.p2p && has_v1 {
            if let Ok(_eng) = crate::engine::load_engine(&self.opts.engine_options) {
                if let Some(magnet) = crate::search::parsed_event_json(ev)
                    .get("magnet")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    let rq_opts =
                        crate::rqbit_engine::RqbitEngineOptions::from(&self.opts.engine_options);
                    if let Ok(rq) = crate::rqbit_engine::RqbitEngine::new(model_dir.to_path_buf(), rq_opts) {
                        let sel = [file_entry.name.clone()];
                        let fres = rq.fetch_torrent_files(
                            crate::rqbit_engine::RqbitSource::Magnet(magnet),
                            model_dir,
                            ev.trackers.clone(),
                            vec![],
                            Some(&sel),
                            Duration::from_millis(self.opts.peer_timeout_ms),
                            Duration::from_millis(self.opts.stall_timeout_ms),
                        );
                        rq.shutdown();
                        if let Ok(out) = fres {
                            if out.complete && dest.is_file() {
                                if let Ok(actual) = nf_core::verify::sha256_file(
                                    dest.to_string_lossy().as_ref(),
                                ) {
                                    if actual.eq_ignore_ascii_case(expected) {
                                        return Ok((dest.to_path_buf(), "p2p"));
                                    }
                                    // Never leave corrupt bytes on disk
                                    let _ = std::fs::remove_file(dest);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Fallback to BEP-19 WebSeeds + flat HF + IPFS gateways (SHA-256 verified)
        let mut seeds: Vec<WebSeed> = ev.web_seed_entries.clone();
        seeds.extend(ipfs_fallback_webseeds(&ev.ipfs_cids));
        if seeds.is_empty() {
            return Err(format!(
                "no webseeds or reachable P2P peers for {}/{}",
                ev.model_id, file_entry.name
            ));
        }

        let Some(expected) = file_entry.sha256.as_deref() else {
            return Err(format!(
                "file {} has no published sha256 in event",
                file_entry.name
            ));
        };

        let candidates: Vec<String> = seeds
            .iter()
            .flat_map(|w| web_seed_file_urls(w, &file_entry.name, None))
            .collect();
        let mut last_error: Option<String> = None;
        let mut saw_tampered = false;
        for url in candidates {
            match download_file_http_sized(&url, dest, expected, Some(file_entry.size)) {
                Ok(r) if r.verified => return Ok((dest.to_path_buf(), "http")),
                Ok(_) => {
                    saw_tampered = true;
                    // download_file_http already deletes .part and never renames on mismatch
                    let _ = std::fs::remove_file(dest);
                }
                Err(e) => last_error = Some(e),
            }
        }

        if saw_tampered {
            Err(format!(
                "SHA-256 mismatch for {} (expected {expected})",
                file_entry.name
            ))
        } else {
            Err(last_error.unwrap_or_else(|| format!("failed to fetch {}", file_entry.name)))
        }
    }
}

pub struct HfProxyHandle {
    pub port: u16,
    pub host: String,
    pub url: String,
    pub cache_dir: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl HfProxyHandle {
    pub fn close(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Poke the listener so accept() wakes immediately
        let connect_host = if self.host == "0.0.0.0" || self.host == "::" {
            "127.0.0.1"
        } else {
            &self.host
        };
        let _ = TcpStream::connect((connect_host, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for HfProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let connect_host = if self.host == "0.0.0.0" || self.host == "::" {
            "127.0.0.1"
        } else {
            &self.host
        };
        let _ = TcpStream::connect((connect_host, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Start the local `HF_ENDPOINT` proxy on a background accept thread and return its handle.
pub fn start_hf_proxy_server(opts: HfProxyOptions, loader: EventLoader) -> Res<HfProxyHandle> {
    let shared_relays = Arc::new(Mutex::new(opts.relays.clone()));
    start_hf_proxy_server_with_relays(opts, loader, shared_relays)
}

fn start_hf_proxy_server_with_relays(
    opts: HfProxyOptions,
    loader: EventLoader,
    shared_relays: Arc<Mutex<Vec<String>>>,
) -> Res<HfProxyHandle> {
    let cache_dir = opts
        .cache_dir
        .clone()
        .unwrap_or_else(default_hf_proxy_cache_dir);
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| format!("hf-proxy mkdir {}: {e}", cache_dir.display()))?;
    let upstream_base = opts.upstream_base.trim_end_matches('/').to_string();
    let bind_addr = format!("{}:{}", opts.host, opts.port);
    let listener =
        TcpListener::bind(&bind_addr).map_err(|e| format!("hf-proxy listen {bind_addr}: {e}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| format!("hf-proxy local_addr: {e}"))?
        .port();
    let url = format!("http://{}:{actual_port}", opts.host);
    let ui = if opts.ui_enabled {
        let u = Arc::new(crate::ui::UiState::new_with_shared_relays(
            url.clone(),
            Arc::clone(&shared_relays),
            None,
        ));
        if let Some((lr_port, lr_lan)) = opts.local_relay_autostart {
            if let Err(e) = u.start_local_relay(lr_port, lr_lan) {
                eprintln!("[nf ui] failed to start --local-relay on port {lr_port}: {e}");
            }
        }
        crate::ui::resume_persisted_services(&u);
        Some(u)
    } else {
        None
    };

    let state = Arc::new(ProxyState {
        opts: opts.clone(),
        relays: shared_relays,
        cache_dir: cache_dir.clone(),
        upstream_base,
        loader,
        catalog: Mutex::new(CachedCatalog {
            events: Vec::new(),
            fetched_at: None,
        }),
        in_flight: Mutex::new(HashMap::new()),
        ui,
    });

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let state_bg = Arc::clone(&state);

    let join = std::thread::Builder::new()
        .name("nf-hf-proxy".into())
        .spawn(move || {
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = conn {
                    if stop_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let st = Arc::clone(&state_bg);
                    std::thread::spawn(move || {
                        let _ = handle_http_connection(stream, &st);
                    });
                }
            }
        })
        .map_err(|e| format!("hf-proxy thread: {e}"))?;

    Ok(HfProxyHandle {
        port: actual_port,
        host: opts.host,
        url,
        cache_dir,
        stop,
        join: Some(join),
    })
}

/// CLI entry: start the local HF_ENDPOINT proxy, print JSON banner, and serve until stopped.
pub fn run_hf_proxy_server(
    opts: HfProxyOptions,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    // Snapshot relay events loader for PoolTransport (or via injected transport when called in tests)
    // Note: since RelayTransport is not Send+Sync+'static, CLI uses PoolTransport inside the loader.
    let _ = transport;
    let shared_relays = Arc::new(Mutex::new(opts.relays.clone()));
    let loader_relays = Arc::clone(&shared_relays);
    let loader: EventLoader = Arc::new(move || {
        let relays = loader_relays.lock().unwrap().clone();
        if relays.is_empty() {
            return Ok(Vec::new());
        }
        query_model_events(&crate::relay::PoolTransport, &relays, json!({"limit": 3000}), 8_000)
    });

    let handle = start_hf_proxy_server_with_relays(opts.clone(), loader, shared_relays)?;
    let ui_url = format!("{}/ui", handle.url);
    let mut banner = serde_json::Map::new();
    banner.insert("ok".into(), json!(true));
    banner.insert(
        "service".into(),
        json!(if opts.ui_enabled { "nf-ui" } else { "hf-proxy" }),
    );
    banner.insert("endpoint".into(), json!(handle.url));
    if opts.ui_enabled {
        banner.insert("uiUrl".into(), json!(ui_url));
    }
    banner.insert("cacheDir".into(), json!(handle.cache_dir.to_string_lossy()));
    banner.insert("p2p".into(), json!(opts.p2p));
    banner.insert("upstreamFallback".into(), json!(opts.upstream_fallback));
    banner.insert("relays".into(), json!(opts.relays));
    banner.insert(
        "usage".into(),
        json!(hf_endpoint_usage_hint(&handle.url, cfg!(windows))),
    );
    write_json_pretty(out, &Value::Object(banner));
    let _ = out.flush();

    if opts.ui_enabled && opts.open_browser {
        crate::ui::open_browser(&ui_url);
    }

    // Block forever serving requests until process receives SIGINT/SIGTERM
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_BUFFERED_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Reject request targets that could cause authority confusion / SSRF when
/// concatenated with `upstream_base` (e.g. `@evil.com/x`, `//evil.com/x`,
/// `http://evil.com/x`, or control characters).
pub fn is_safe_proxy_request_target(raw_url: &str) -> bool {
    if raw_url.is_empty()
        || !raw_url.starts_with('/')
        || raw_url.starts_with("//")
        || raw_url.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let path_part = raw_url.split(['?', '#']).next().unwrap_or("");
    if path_part.contains('@') || path_part.contains('\\') {
        return false;
    }
    true
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return if buf.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line(
                    String::from_utf8_lossy(&buf).into_owned(),
                ))
            };
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
        let avail_len = avail.len();
        if buf.len() + avail_len > max_bytes {
            reader.consume(avail_len);
            return Ok(BoundedLine::TooLong);
        }
        buf.extend_from_slice(avail);
        reader.consume(avail_len);
    }
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    head_only: bool,
) -> std::io::Result<()> {
    let payload = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let reason = status_reason(status);
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
        payload.len()
    )?;
    if !head_only {
        stream.write_all(payload.as_bytes())?;
    }
    stream.flush()
}

fn proxy_upstream(
    stream: &mut TcpStream,
    method: &str,
    raw_url: &str,
    headers: &HashMap<String, String>,
    state: &ProxyState,
) -> std::io::Result<()> {
    if !state.opts.upstream_fallback {
        return write_json_response(
            stream,
            404,
            &json!({"error": "Repository not found on NostrFace relays (upstream fallback disabled)"}),
            method == "HEAD",
        );
    }
    if !is_safe_proxy_request_target(raw_url) {
        return write_json_response(
            stream,
            400,
            &json!({"error": "Invalid request target"}),
            method == "HEAD",
        );
    }
    let target = format!("{}{}", state.upstream_base, raw_url);
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let call_res = if method == "HEAD" {
        let mut req = agent
            .head(&target)
            .header("User-Agent", "nostrface-hf-proxy/0.2");
        if let Some(r) = headers.get("range") {
            req = req.header("Range", r);
        }
        if let Some(a) = headers.get("accept") {
            req = req.header("Accept", a);
        }
        req.call()
    } else {
        let mut req = agent
            .get(&target)
            .header("User-Agent", "nostrface-hf-proxy/0.2");
        if let Some(r) = headers.get("range") {
            req = req.header("Range", r);
        }
        if let Some(a) = headers.get("accept") {
            req = req.header("Accept", a);
        }
        req.call()
    };

    let mut up = match call_res {
        Ok(r) => r,
        Err(e) => {
            return write_json_response(
                stream,
                504,
                &json!({"error": "UpstreamUnavailable", "message": e.to_string()}),
                method == "HEAD",
            );
        }
    };

    let status = up.status().as_u16();
    let reason = status_reason(status);
    let mut resp_hdrs: Vec<(String, String)> =
        vec![("x-nostrface-source".into(), "upstream-hf".into())];
    for h in [
        "content-type",
        "content-length",
        "content-range",
        "accept-ranges",
        "etag",
        "x-repo-commit",
        "x-linked-size",
        "x-linked-etag",
    ] {
        if let Some(v) = up.headers().get(h).and_then(|v| v.to_str().ok()) {
            resp_hdrs.push((h.to_string(), v.to_string()));
        }
    }

    // If upstream omitted content-length (e.g. chunked), read body to supply accurate length over HTTP/1.1 connection: close
    let has_len = resp_hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if method == "HEAD" {
        write!(stream, "HTTP/1.1 {status} {reason}\r\n")?;
        for (k, v) in &resp_hdrs {
            write!(stream, "{k}: {v}\r\n")?;
        }
        write!(stream, "connection: close\r\n\r\n")?;
        return stream.flush();
    }

    if has_len {
        write!(stream, "HTTP/1.1 {status} {reason}\r\n")?;
        for (k, v) in &resp_hdrs {
            write!(stream, "{k}: {v}\r\n")?;
        }
        write!(stream, "connection: close\r\n\r\n")?;
        let mut reader = up.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
        }
        stream.flush()
    } else {
        let mut body = Vec::new();
        let mut limited = up
            .body_mut()
            .as_reader()
            .take((MAX_BUFFERED_UPSTREAM_BODY_BYTES + 1) as u64);
        if let Err(e) = limited.read_to_end(&mut body) {
            return write_json_response(
                stream,
                502,
                &json!({"error": "UpstreamReadError", "message": e.to_string()}),
                false,
            );
        }
        if body.len() > MAX_BUFFERED_UPSTREAM_BODY_BYTES {
            return write_json_response(
                stream,
                502,
                &json!({"error": "UpstreamBodyTooLarge", "message": "upstream response without content-length exceeded 16 MiB limit"}),
                false,
            );
        }
        write!(stream, "HTTP/1.1 {status} {reason}\r\n")?;
        for (k, v) in &resp_hdrs {
            write!(stream, "{k}: {v}\r\n")?;
        }
        write!(
            stream,
            "content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(&body)?;
        stream.flush()
    }
}

fn handle_http_connection(mut stream: TcpStream, state: &ProxyState) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let request_line = match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? {
        BoundedLine::Eof => return Ok(()),
        BoundedLine::TooLong => {
            return write_json_response(
                &mut stream,
                414,
                &json!({"error": "Request line exceeds 8 KiB limit"}),
                false,
            );
        }
        BoundedLine::Line(l) => l,
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json_response(&mut stream, 400, &json!({"error": "Malformed request"}), false);
    }
    let method = parts[0].to_string();
    let raw_url = parts[1].to_string();

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_count = 0usize;
    loop {
        let line = match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                return write_json_response(
                    &mut stream,
                    431,
                    &json!({"error": "Header line exceeds 8 KiB limit"}),
                    method == "HEAD",
                );
            }
            BoundedLine::Line(l) => l,
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return write_json_response(
                &mut stream,
                431,
                &json!({"error": "Too many request headers (max 64)"}),
                method == "HEAD",
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let head_only = method == "HEAD";
    if !is_safe_proxy_request_target(&raw_url) {
        return write_json_response(
            &mut stream,
            400,
            &json!({"error": "Invalid request target"}),
            head_only,
        );
    }
    if is_loopback_bind(&state.opts.host)
        && (!is_allowed_host_header(headers.get("host").map(|s| s.as_str()))
            || !is_allowed_origin(&headers))
    {
        return write_json_response(
            &mut stream,
            403,
            &json!({"error": "Forbidden host or cross-site origin"}),
            head_only,
        );
    }
    let allow_post = state.ui.is_some();
    if method != "GET" && method != "HEAD" && !(allow_post && method == "POST") {
        return write_json_response(
            &mut stream,
            405,
            &json!({"error": "Method not allowed (read-only HF_ENDPOINT proxy)"}),
            false,
        );
    }

    let mut body: Vec<u8> = Vec::new();
    if method == "POST" {
        const MAX_UI_BODY: usize = 256 * 1024;
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if content_len > MAX_UI_BODY {
            return write_json_response(
                &mut stream,
                400,
                &json!({"error": "Request body exceeds 256 KiB limit"}),
                false,
            );
        }
        if content_len > 0 {
            body.resize(content_len, 0);
            reader.read_exact(&mut body)?;
        }
    }

    let (pathname, query) = match raw_url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_url.as_str(), ""),
    };

    // Security: explicitly reject path traversal before any route dispatch or upstream proxy
    if has_unsafe_path_segment(pathname) {
        return write_json_response(
            &mut stream,
            400,
            &json!({"error": "Unsafe path segment rejected"}),
            head_only,
        );
    }

    if let Some(ui) = &state.ui {
        if pathname == "/api/local/catalog" && query.split('&').any(|kv| kv == "refresh=1") {
            state.catalog.lock().unwrap().fetched_at = None;
        }
        if crate::ui::try_handle_ui_request(
            &mut stream,
            &method,
            pathname,
            query,
            &headers,
            &body,
            ui,
            &|| state.get_events(),
            &|| state.get_events_cached_only(),
        )? {
            if method == "POST" && pathname == "/api/local/relays" {
                state.catalog.lock().unwrap().fetched_at = None;
            }
            return Ok(());
        }
    }
    if method == "POST" {
        return write_json_response(
            &mut stream,
            405,
            &json!({"error": "Method not allowed"}),
            false,
        );
    }

    let Some(route) = parse_hf_proxy_path(pathname) else {
        return proxy_upstream(&mut stream, &method, &raw_url, &headers, state);
    };

    match route {
        ParsedRoute::Health => {
            let evs = state.get_events().unwrap_or_default();
            let relays = state.relays.lock().unwrap().clone();
            write_json_response(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "service": "nostrface-hf-proxy",
                    "relays": relays,
                    "cacheDir": state.cache_dir.to_string_lossy(),
                    "p2p": state.opts.p2p,
                    "upstreamFallback": state.opts.upstream_fallback,
                    "indexedEvents": evs.len(),
                }),
                head_only,
            )
        }
        ParsedRoute::RepoInfo {
            repo_type,
            repo_id,
            revision,
        } => {
            let events = match state.get_events() {
                Ok(e) => e,
                Err(err) => {
                    return write_json_response(
                        &mut stream,
                        502,
                        &json!({"error": "RelayUnavailable", "message": err}),
                        head_only,
                    );
                }
            };
            let Some(ev) = select_proxy_event(
                &events,
                repo_type,
                &repo_id,
                revision.as_deref(),
                &state.opts.authors,
            ) else {
                return proxy_upstream(&mut stream, &method, &raw_url, &headers, state);
            };
            write_json_response(&mut stream, 200, &build_hf_repo_info_json(ev), head_only)
        }
        ParsedRoute::Tree {
            repo_type,
            repo_id,
            revision,
            subdir,
        } => {
            let events = match state.get_events() {
                Ok(e) => e,
                Err(err) => {
                    return write_json_response(
                        &mut stream,
                        502,
                        &json!({"error": "RelayUnavailable", "message": err}),
                        head_only,
                    );
                }
            };
            let Some(ev) = select_proxy_event(
                &events,
                repo_type,
                &repo_id,
                Some(&revision),
                &state.opts.authors,
            ) else {
                return proxy_upstream(&mut stream, &method, &raw_url, &headers, state);
            };
            let recursive = query.split('&').any(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| k == "recursive" && (v == "true" || v == "1"))
                    .unwrap_or(false)
            });
            write_json_response(
                &mut stream,
                200,
                &build_hf_tree_json(ev, &subdir, recursive),
                head_only,
            )
        }
        ParsedRoute::Resolve {
            repo_type,
            repo_id,
            revision,
            file_path,
        } => {
            let events = match state.get_events() {
                Ok(e) => e,
                Err(err) => {
                    return write_json_response(
                        &mut stream,
                        502,
                        &json!({"error": "RelayUnavailable", "message": err}),
                        head_only,
                    );
                }
            };
            let Some(ev) = select_proxy_event(
                &events,
                repo_type,
                &repo_id,
                Some(&revision),
                &state.opts.authors,
            ) else {
                return proxy_upstream(&mut stream, &method, &raw_url, &headers, state);
            };
            let Some(file_entry) = ev.files.iter().find(|f| f.name == file_path) else {
                return write_json_response(
                    &mut stream,
                    404,
                    &json!({"error": format!("File {file_path} not found in {}", ev.model_id)}),
                    head_only,
                );
            };

            let commit_sha = ev.revision.as_deref().unwrap_or(&ev.info_hash_hex);
            let etag = match &file_entry.sha256 {
                Some(s) => format!("\"{s}\""),
                None => format!("\"{}-{}\"", ev.info_hash_hex, file_entry.size),
            };
            let ct = content_type_for_path(&file_entry.name);

            if head_only {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: {ct}\r\ncontent-length: {}\r\naccept-ranges: bytes\r\netag: {etag}\r\nx-repo-commit: {commit_sha}\r\nx-linked-size: {}\r\nx-linked-etag: {etag}\r\nx-nostrface-infohash: {}\r\nconnection: close\r\n\r\n",
                    file_entry.size, file_entry.size, ev.info_hash_hex
                )?;
                return stream.flush();
            }

            let (local_path, source) = match state.ensure_verified_file(ev, &file_entry.name) {
                Ok(v) => v,
                Err(err) => {
                    return write_json_response(
                        &mut stream,
                        502,
                        &json!({"error": "DownloadVerificationError", "message": err}),
                        false,
                    );
                }
            };

            let total_size = std::fs::metadata(&local_path)
                .map(|m| m.len())
                .unwrap_or(file_entry.size);
            let verified_hdr = if file_entry.sha256.is_some() {
                "sha256"
            } else {
                "size"
            };

            match parse_byte_range(headers.get("range").map(|s| s.as_str()), total_size) {
                ByteRangeResult::Unsatisfiable => {
                    write!(
                        stream,
                        "HTTP/1.1 416 Range Not Satisfiable\r\ncontent-range: bytes */{total_size}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    )?;
                    stream.flush()
                }
                ByteRangeResult::Range { start, end } => {
                    let len = end - start + 1;
                    write!(
                        stream,
                        "HTTP/1.1 206 Partial Content\r\ncontent-type: {ct}\r\ncontent-length: {len}\r\ncontent-range: bytes {start}-{end}/{total_size}\r\naccept-ranges: bytes\r\netag: {etag}\r\nx-repo-commit: {commit_sha}\r\nx-linked-size: {}\r\nx-linked-etag: {etag}\r\nx-nostrface-infohash: {}\r\nx-nostrface-source: {source}\r\nx-nostrface-verified: {verified_hdr}\r\nconnection: close\r\n\r\n",
                        file_entry.size, ev.info_hash_hex
                    )?;
                    let mut f = File::open(&local_path)?;
                    f.seek(SeekFrom::Start(start))?;
                    let mut remaining = len;
                    let mut buf = [0u8; 64 * 1024];
                    while remaining > 0 {
                        let to_read = (remaining as usize).min(buf.len());
                        let n = f.read(&mut buf[..to_read])?;
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n])?;
                        remaining -= n as u64;
                    }
                    stream.flush()
                }
                ByteRangeResult::None => {
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: {ct}\r\ncontent-length: {total_size}\r\naccept-ranges: bytes\r\netag: {etag}\r\nx-repo-commit: {commit_sha}\r\nx-linked-size: {}\r\nx-linked-etag: {etag}\r\nx-nostrface-infohash: {}\r\nx-nostrface-source: {source}\r\nx-nostrface-verified: {verified_hdr}\r\nconnection: close\r\n\r\n",
                        file_entry.size, ev.info_hash_hex
                    )?;
                    let mut f = File::open(&local_path)?;
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n])?;
                    }
                    stream.flush()
                }
            }
        }
    }
}
