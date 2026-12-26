//! Embedded Local Web UI (`nf ui` / `nf serve --ui`) and `/api/local/*` JSON API.
//!
//! Serves a zero-CDN, single-file dark UI embedded via `include_str!` alongside
//! the existing `HF_ENDPOINT` proxy, protected by loopback `Host`/`Origin`
//! checks plus a per-session `X-NF-Token` header on mutating `POST` routes.

use std::collections::HashMap;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nf_core::nip35::ParsedModelEvent;
use nf_core::slices::partition_model_slices;
use serde_json::{json, Value};

use crate::cli::DownloadInput;
use crate::cross_seed::{
    cross_seed_launch, discover_default_scan_roots, scan_local_stores_with_cache, CrossSeedInput,
};
use crate::pledge::{
    config_json, default_config_path, default_data_dir, dir_usage_bytes,
    free_disk_bytes, install_autostart, sanitize_model_folder, uninstall_autostart, PledgeConfig,
    DEFAULT_BT_PORT, DEFAULT_CATALOG_INDEX_URL, DEFAULT_DISK_BUDGET_BYTES, DEFAULT_MAX_CONNS,
    DEFAULT_STATS_URL, DEFAULT_UPLOAD_LIMIT_BYTES,
};

const STATS_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const SLICE_TARGET_BYTES: u64 = 8 * 1024 * 1024 * 1024;

const EMBEDDED_UI_HTML: &str = include_str!("ui_assets/index.html");
static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

fn loopback_endpoint(port: u16) -> String {
    format!("{}://{}:{}", "http", "127.0.0.1", port)
}

#[derive(Clone, Debug)]
pub struct LocalJob {
    pub id: u64,
    pub kind: String,
    pub model_id: String,
    pub slice: Option<String>,
    pub status: String,
    pub message: String,
    pub created_at: u64,
}

impl LocalJob {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "modelId": self.model_id,
            "slice": self.slice,
            "status": self.status,
            "message": self.message,
            "createdAt": self.created_at,
        })
    }
}

pub struct RunnerHandle {
    pub model_id: String,
    pub runtime: String,
    pub port: u16,
    pub child: Child,
}

#[derive(Clone, Debug)]
pub struct SeedSample {
    pub ts: u64,
    pub active_jobs: usize,
    pub local_models: usize,
    pub upload_bps: u64,
}

pub const DEFAULT_LOCAL_RELAY_PORT: u16 = 7284;

pub struct EmbeddedLocalRelay {
    pub runtime: Option<tokio::runtime::Runtime>,
    pub handle: Option<nf_relay::RelayHandle>,
    pub port: u16,
    pub lan: bool,
    pub db_path: PathBuf,
    pub syncing: Arc<AtomicBool>,
    pub last_sync_at: Option<u64>,
    pub last_sync_events: Option<usize>,
    pub last_sync_error: Option<String>,
}

pub struct UiState {
    pub token: String,
    pub endpoint: String,
    pub relays: Arc<Mutex<Vec<String>>>,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub started_at: u64,
    pub jobs: Mutex<Vec<LocalJob>>,
    pub runner: Mutex<Option<RunnerHandle>>,
    pub hash_cache: Mutex<HashMap<String, String>>,
    pub seed_history: Mutex<Vec<SeedSample>>,
    pub cross_seed_stop: Mutex<Option<Arc<AtomicBool>>>,
    pub live_seeding_swarms: AtomicUsize,
    pub live_uploaded_bytes: AtomicU64,
    pub stats_cache: Mutex<Option<(Instant, Vec<Value>)>>,
    pub last_scan: Mutex<Option<Value>>,
    pub seed_engine: Mutex<Option<Arc<crate::engine::Engine>>>,
    pub published_seeds: Mutex<Vec<crate::engine::SeedHandle>>,
    pub local_relay: Mutex<EmbeddedLocalRelay>,
}

impl UiState {
    pub fn new(endpoint: String, relays: Vec<String>, data_dir: Option<PathBuf>) -> Self {
        Self::new_with_shared_relays(endpoint, Arc::new(Mutex::new(relays)), data_dir)
    }

    pub fn new_with_shared_relays(
        endpoint: String,
        relays: Arc<Mutex<Vec<String>>>,
        data_dir: Option<PathBuf>,
    ) -> Self {
        let token = generate_session_token();
        let config_path = match data_dir {
            Some(ref custom) => custom.join("seeder.json"),
            None => default_config_path(None),
        };
        let dir = data_dir.unwrap_or_else(|| default_data_dir(None));
        let relay_db_path = dir.join("relay").join("events.db");
        Self {
            token,
            endpoint,
            relays,
            data_dir: dir,
            config_path,
            started_at: now_unix_secs(),
            jobs: Mutex::new(Vec::new()),
            runner: Mutex::new(None),
            hash_cache: Mutex::new(HashMap::new()),
            seed_history: Mutex::new(Vec::new()),
            cross_seed_stop: Mutex::new(None),
            live_seeding_swarms: AtomicUsize::new(0),
            live_uploaded_bytes: AtomicU64::new(0),
            stats_cache: Mutex::new(None),
            last_scan: Mutex::new(None),
            seed_engine: Mutex::new(None),
            published_seeds: Mutex::new(Vec::new()),
            local_relay: Mutex::new(EmbeddedLocalRelay {
                runtime: None,
                handle: None,
                port: DEFAULT_LOCAL_RELAY_PORT,
                lan: false,
                db_path: relay_db_path,
                syncing: Arc::new(AtomicBool::new(false)),
                last_sync_at: None,
                last_sync_events: None,
                last_sync_error: None,
            }),
        }
    }

    pub fn current_relays(&self) -> Vec<String> {
        self.relays.lock().unwrap().clone()
    }

    pub fn set_relays(&self, next: Vec<String>) {
        *self.relays.lock().unwrap() = next;
        *self.stats_cache.lock().unwrap() = None;
    }

    fn fetch_local_lan_catalog_archives(&self) -> Vec<Value> {
        for r in self.current_relays() {
            if !crate::relay::is_local_or_lan_ws_url(&r) {
                continue;
            }
            let Some(http_base) = crate::relay::ws_to_http_base_url(&r) else {
                continue;
            };
            let idx_url = format!("{http_base}/catalog-index.json");
            if let Ok(StatsFetchResult::Updated { archives, .. }) =
                fetch_stats_conditional(&idx_url, None)
            {
                if !archives.is_empty() {
                    return archives;
                }
            }
        }
        Vec::new()
    }

    fn merge_archive_lists(primary_local: Vec<Value>, fallback_remote: Vec<Value>) -> Vec<Value> {
        if primary_local.is_empty() {
            return fallback_remote;
        }
        if fallback_remote.is_empty() {
            return primary_local;
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(primary_local.len() + fallback_remote.len());
        for item in primary_local.into_iter().chain(fallback_remote.into_iter()) {
            let key = item
                .get("infoHashHex")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| item.get("modelId").and_then(|v| v.as_str()))
                .unwrap_or("")
                .to_ascii_lowercase();
            if !key.is_empty() && seen.insert(key) {
                out.push(item);
            }
        }
        out
    }

    fn load_stats_archives_local_only(&self) -> Vec<Value> {
        let relays = self.current_relays();
        let has_nostrface = relays.iter().any(|r| r.contains("nostrface.co"));
        let has_local = relays.iter().any(|r| crate::relay::is_local_or_lan_ws_url(r));
        if !has_nostrface && !has_local {
            return Vec::new();
        }
        if let Some((_, items)) = self.stats_cache.lock().unwrap().as_ref() {
            return items.clone();
        }
        if has_local {
            let local_items = self.fetch_local_lan_catalog_archives();
            if !has_nostrface || local_items.len() >= 100 {
                if !local_items.is_empty() {
                    *self.stats_cache.lock().unwrap() = Some((Instant::now(), local_items.clone()));
                }
                return local_items;
            }
            let (disk_items, _) = load_stats_disk_cache();
            let merged = Self::merge_archive_lists(local_items, disk_items);
            if !merged.is_empty() {
                *self.stats_cache.lock().unwrap() = Some((Instant::now(), merged.clone()));
            }
            return merged;
        }
        let (disk_items, _) = load_stats_disk_cache();
        if !disk_items.is_empty() {
            *self.stats_cache.lock().unwrap() = Some((Instant::now(), disk_items.clone()));
        }
        disk_items
    }

    fn fetch_stats_archives(&self, force: bool) -> Vec<Value> {
        let relays = self.current_relays();
        let has_nostrface = relays.iter().any(|r| r.contains("nostrface.co"));
        let has_local = relays.iter().any(|r| crate::relay::is_local_or_lan_ws_url(r));
        if !has_nostrface && !has_local {
            return Vec::new();
        }

        if !force {
            if let Some((ts, items)) = self.stats_cache.lock().unwrap().as_ref() {
                if ts.elapsed() < STATS_CACHE_TTL {
                    return items.clone();
                }
            }
        }

        let local_items = if has_local {
            self.fetch_local_lan_catalog_archives()
        } else {
            Vec::new()
        };

        // Air-gapped / LAN-only mode OR mirrored local SQLite catalog: zero clearnet calls!
        if !has_nostrface || (!force && local_items.len() >= 100) {
            *self.stats_cache.lock().unwrap() = Some((Instant::now(), local_items.clone()));
            return local_items;
        }

        let mem_stale = self
            .stats_cache
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, items)| items.clone());

        let (disk_items, meta) = load_stats_disk_cache();
        let now = now_unix_secs();
        if !force && !disk_items.is_empty() && now.saturating_sub(meta.fetched_at) < STATS_CACHE_TTL.as_secs() {
            let merged = Self::merge_archive_lists(local_items, disk_items);
            *self.stats_cache.lock().unwrap() = Some((Instant::now(), merged.clone()));
            return merged;
        }

        let fallback = mem_stale.unwrap_or(disk_items);
        let etag_hdr = if fallback.is_empty() { None } else { meta.etag.as_deref() };
        for url in [DEFAULT_CATALOG_INDEX_URL, DEFAULT_STATS_URL] {
            match fetch_stats_conditional(url, etag_hdr) {
                Ok(StatsFetchResult::NotModified(new_etag)) => {
                    save_stats_meta(new_etag.or(meta.etag), now);
                    let merged = Self::merge_archive_lists(local_items, fallback);
                    *self.stats_cache.lock().unwrap() = Some((Instant::now(), merged.clone()));
                    return merged;
                }
                Ok(StatsFetchResult::Updated { raw_body, archives, etag }) if !archives.is_empty() => {
                    save_stats_disk_cache(&raw_body, etag, now);
                    let merged = Self::merge_archive_lists(local_items, archives);
                    *self.stats_cache.lock().unwrap() = Some((Instant::now(), merged.clone()));
                    return merged;
                }
                _ => continue,
            }
        }
        Self::merge_archive_lists(local_items, fallback)
    }

    fn merged_catalog_items(
        &self,
        events: &[ParsedModelEvent],
        local_only: bool,
        force_stats: bool,
    ) -> Vec<Value> {
        let stats_archives = if local_only {
            self.load_stats_archives_local_only()
        } else {
            self.fetch_stats_archives(force_stats)
        };
        let mut by_id: HashMap<String, Value> = HashMap::with_capacity(stats_archives.len() + events.len());

        for a in stats_archives {
            let Some(model_id) = a.get("modelId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let total_size = a.get("totalSize").and_then(|v| v.as_u64()).unwrap_or(0);
            let est_slices = if total_size > 0 {
                total_size.div_ceil(SLICE_TARGET_BYTES).max(1)
            } else {
                1
            };
            let key = model_id.to_ascii_lowercase();
            let item = json!({
                "modelId": model_id,
                "title": a.get("title").and_then(|v| v.as_str()).unwrap_or(model_id),
                "type": a.get("type").and_then(|v| v.as_str()).unwrap_or("model"),
                "totalSize": total_size,
                "fileCount": a.get("filesCount").and_then(|v| v.as_u64()).unwrap_or(0),
                "sliceCount": est_slices,
                "formats": a.get("formats").cloned().unwrap_or_else(|| json!([])),
                "seeders": a.get("seeders").and_then(|v| v.as_u64()).unwrap_or(0),
                "leechers": a.get("leechers").and_then(|v| v.as_u64()).unwrap_or(0),
                "webSeeds": 0,
                "infoHash": a.get("infoHashHex").and_then(|v| v.as_str()).unwrap_or(""),
                "infoHashV2": a.get("infoHashV2").cloned().unwrap_or(Value::Null),
                "ipfsCids": a.get("ipfsCids").cloned().unwrap_or_else(|| json!([])),
                "eventId": a.get("eventId").and_then(|v| v.as_str()).unwrap_or(""),
                "createdAt": a.get("createdAt").and_then(|v| v.as_i64()).unwrap_or(0),
                "source": "stats",
            });
            by_id.insert(key, item);
        }

        let mut dedup: HashMap<String, &ParsedModelEvent> = HashMap::new();
        for ev in events {
            let key = ev.model_id.to_ascii_lowercase();
            match dedup.get(&key) {
                Some(prev) if prev.event.created_at >= ev.event.created_at => {}
                _ => {
                    dedup.insert(key, ev);
                }
            }
        }

        for (key, ev) in dedup {
            let slices = partition_model_slices(&ev.files, None);
            let slice_count = slices.len().max(1);
            if let Some(existing) = by_id.get_mut(&key) {
                if let Some(obj) = existing.as_object_mut() {
                    obj.insert("fileCount".into(), json!(ev.files.len()));
                    obj.insert("sliceCount".into(), json!(slice_count));
                    obj.insert("webSeeds".into(), json!(ev.web_seed_entries.len()));
                    let prev_ts = obj.get("createdAt").and_then(|v| v.as_i64()).unwrap_or(0);
                    if ev.event.created_at > prev_ts {
                        obj.insert("createdAt".into(), json!(ev.event.created_at));
                        obj.insert("eventId".into(), json!(ev.event.id));
                        obj.insert("infoHash".into(), json!(ev.info_hash_hex));
                        obj.insert("infoHashV2".into(), json!(ev.info_hash_v2));
                        obj.insert("totalSize".into(), json!(ev.total_size));
                        obj.insert("formats".into(), json!(ev.formats));
                        obj.insert("ipfsCids".into(), json!(ev.ipfs_cids));
                        obj.insert("title".into(), json!(ev.title));
                    }
                }
            } else {
                by_id.insert(
                    key,
                    json!({
                        "modelId": ev.model_id,
                        "title": ev.title,
                        "type": ev.model_type.as_str(),
                        "totalSize": ev.total_size,
                        "fileCount": ev.files.len(),
                        "sliceCount": slice_count,
                        "formats": ev.formats,
                        "seeders": ev.web_seed_entries.len(),
                        "leechers": 0,
                        "webSeeds": ev.web_seed_entries.len(),
                        "infoHash": ev.info_hash_hex,
                        "infoHashV2": ev.info_hash_v2,
                        "ipfsCids": ev.ipfs_cids,
                        "eventId": ev.event.id,
                        "createdAt": ev.event.created_at,
                        "source": "relay",
                    }),
                );
            }
        }

        let mut items: Vec<Value> = by_id.into_values().collect();
        items.sort_by(|a, b| {
            let ca = a.get("createdAt").and_then(|v| v.as_i64()).unwrap_or(0);
            let cb = b.get("createdAt").and_then(|v| v.as_i64()).unwrap_or(0);
            cb.cmp(&ca)
        });
        items
    }

    fn stop_cross_seed(&self) -> bool {
        let mut guard = self.cross_seed_stop.lock().unwrap();
        if let Some(flag) = guard.take() {
            flag.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    fn record_seed_sample(&self, active_jobs: usize, local_models: usize, upload_bps: u64) -> Vec<Value> {
        let mut hist = self.seed_history.lock().unwrap();
        let now = now_unix_secs();
        let should_push = hist
            .last()
            .map(|last| now.saturating_sub(last.ts) >= 3 || last.active_jobs != active_jobs)
            .unwrap_or(true);
        if should_push {
            hist.push(SeedSample {
                ts: now,
                active_jobs,
                local_models,
                upload_bps,
            });
            if hist.len() > 24 {
                let excess = hist.len() - 24;
                hist.drain(0..excess);
            }
        }
        hist.iter()
            .map(|s| {
                json!({
                    "ts": s.ts,
                    "activeJobs": s.active_jobs,
                    "localModels": s.local_models,
                    "uploadBps": s.upload_bps,
                })
            })
            .collect()
    }

    pub fn render_html(&self) -> String {
        EMBEDDED_UI_HTML.replace("__NF_SESSION_TOKEN__", &self.token)
    }

    pub fn load_pledge_config(&self) -> PledgeConfig {
        let saved: Option<Value> = std::fs::read_to_string(&self.config_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let get = |k: &str| saved.as_ref().and_then(|v| v.get(k));
        PledgeConfig {
            disk_budget_bytes: get("diskBudgetBytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_DISK_BUDGET_BYTES),
            upload_limit_bytes: get("uploadLimitBytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_UPLOAD_LIMIT_BYTES),
            download_limit_bytes: get("downloadLimitBytes").and_then(|v| v.as_u64()),
            dir: get("dir")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| self.data_dir.to_string_lossy().to_string()),
            bt_port: get("btPort")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(DEFAULT_BT_PORT),
            max_conns: get("maxConns")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(DEFAULT_MAX_CONNS),
            include_cross_seed: get("includeCrossSeed")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            auto_start: get("autoStart").and_then(|v| v.as_bool()).unwrap_or(false),
            relays: get("relays")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| self.current_relays()),
        }
    }

    fn push_job(&self, kind: &str, model_id: &str, slice: Option<String>, msg: &str) -> u64 {
        let id = JOB_SEQ.fetch_add(1, Ordering::SeqCst);
        let job = LocalJob {
            id,
            kind: kind.to_string(),
            model_id: model_id.to_string(),
            slice,
            status: "running".to_string(),
            message: msg.to_string(),
            created_at: now_unix_secs(),
        };
        let mut guard = self.jobs.lock().unwrap();
        guard.insert(0, job);
        if guard.len() > 40 {
            guard.truncate(40);
        }
        id
    }

    fn update_job(&self, id: u64, status: &str, msg: String) {
        let mut guard = self.jobs.lock().unwrap();
        if let Some(j) = guard.iter_mut().find(|j| j.id == id) {
            j.status = status.to_string();
            j.message = msg;
        }
    }

    fn remove_job(&self, id: u64) -> bool {
        let mut guard = self.jobs.lock().unwrap();
        let before = guard.len();
        guard.retain(|j| j.id != id);
        guard.len() != before
    }

    fn remove_jobs_by_kind(&self, kind: &str) {
        let mut guard = self.jobs.lock().unwrap();
        guard.retain(|j| j.kind != kind);
    }

    fn runner_status_json(&self) -> Value {
        let mut guard = self.runner.lock().unwrap();
        if let Some(h) = guard.as_mut() {
            match h.child.try_wait() {
                Ok(Some(_)) => {
                    *guard = None;
                    return json!({"running": false});
                }
                Ok(None) | Err(_) => {
                    return json!({
                        "running": true,
                        "modelId": h.model_id,
                        "runtime": h.runtime,
                        "port": h.port,
                        "pid": h.child.id(),
                        "endpoint": loopback_endpoint(h.port),
                    });
                }
            }
        }
        json!({"running": false})
    }

    fn stop_runner(&self) -> bool {
        let mut guard = self.runner.lock().unwrap();
        if let Some(mut h) = guard.take() {
            let _ = h.child.kill();
            let _ = h.child.wait();
            return true;
        }
        false
    }
    pub fn nkey_path(&self) -> PathBuf {
        self.config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("nkey")
    }

    pub fn ui_state_path(&self) -> PathBuf {
        self.config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("ui_state.json")
    }

    pub fn load_persisted_ui_state(&self) -> Value {
        std::fs::read_to_string(self.ui_state_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({"crossSeedActive": false, "publishedModels": []}))
    }

    pub fn save_persisted_ui_state(&self, val: &Value) {
        let path = self.ui_state_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(val) {
            let _ = std::fs::write(path, text);
        }
    }

    pub fn set_cross_seed_persisted(&self, active: bool) {
        let mut doc = self.load_persisted_ui_state();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("crossSeedActive".into(), json!(active));
        }
        self.save_persisted_ui_state(&doc);
    }

    pub fn set_local_relay_persisted(&self, enabled: bool, port: u16, lan: bool) {
        let mut doc = self.load_persisted_ui_state();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert(
                "localRelay".into(),
                json!({
                    "enabled": enabled,
                    "port": port,
                    "lan": lan,
                }),
            );
        }
        self.save_persisted_ui_state(&doc);
    }

    pub fn save_relays_to_seeder_config(&self, relays: &[String]) {
        let mut cfg = self.load_pledge_config();
        cfg.relays = relays.to_vec();
        if let Some(parent) = self.config_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(&config_json(&cfg)) {
            let _ = std::fs::write(&self.config_path, text);
        }
    }

    pub fn local_relay_status_json(&self) -> Value {
        let guard = self.local_relay.lock().unwrap();
        let running = guard.handle.is_some();
        let port = guard
            .handle
            .as_ref()
            .map(|h| h.port)
            .unwrap_or(guard.port);
        let url = format!("ws://127.0.0.1:{port}");
        let bind_host = if guard.lan { "0.0.0.0" } else { "127.0.0.1" };
        let (stored_events, stored_archives) = if let Some(ref h) = guard.handle {
            h.counts()
        } else if guard.db_path.exists() {
            nf_relay::store::RelayStore::read_only_counts(&guard.db_path).unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let db_bytes = std::fs::metadata(&guard.db_path)
            .map(|m| m.len())
            .unwrap_or(0);
        json!({
            "running": running,
            "url": url,
            "bindHost": bind_host,
            "port": port,
            "lan": guard.lan,
            "dbPath": guard.db_path.to_string_lossy(),
            "dbBytes": db_bytes,
            "storedEvents": stored_events,
            "storedArchives": stored_archives,
            "syncing": guard.syncing.load(Ordering::Relaxed),
            "lastSyncAt": guard.last_sync_at,
            "lastSyncEvents": guard.last_sync_events,
            "lastSyncError": guard.last_sync_error,
        })
    }

    pub fn start_local_relay(&self, requested_port: u16, lan: bool) -> Result<Value, String> {
        self.start_local_relay_inner(
            if requested_port == 0 {
                DEFAULT_LOCAL_RELAY_PORT
            } else {
                requested_port
            },
            lan,
        )
    }

    fn start_local_relay_inner(&self, port: u16, lan: bool) -> Result<Value, String> {
        let bind_host = if lan { "0.0.0.0" } else { "127.0.0.1" };
        let bound_port = {
            let mut guard = self.local_relay.lock().unwrap();
            if let Some(ref existing) = guard.handle {
                if existing.port == port && guard.lan == lan {
                    existing.port
                } else {
                    if let (Some(h), Some(ref rt)) = (guard.handle.take(), guard.runtime.as_ref()) {
                        rt.block_on(h.close());
                    }
                    0
                }
            } else {
                0
            }
        };

        let actual_port = if bound_port != 0 {
            bound_port
        } else {
            let mut guard = self.local_relay.lock().unwrap();
            if guard.runtime.is_none() {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .thread_name("nf-ui-local-relay")
                    .build()
                    .map_err(|e| format!("tokio runtime init: {e}"))?;
                guard.runtime = Some(rt);
            }
            let db_path = guard.db_path.clone();
            let rt = guard.runtime.as_ref().unwrap();
            let handle = rt.block_on(nf_relay::start_relay(nf_relay::RelayConfig {
                host: bind_host.to_string(),
                port,
                data_path: Some(db_path),
                ..Default::default()
            }))?;
            let bp = handle.port;
            guard.port = bp;
            guard.lan = lan;
            guard.handle = Some(handle);
            bp
        };

        let local_ws = format!("ws://127.0.0.1:{actual_port}");
        let mut next_relays = vec![local_ws.clone()];
        for r in self.current_relays() {
            if !r.eq_ignore_ascii_case(&local_ws) {
                next_relays.push(r);
            }
        }
        self.set_relays(next_relays.clone());
        self.save_relays_to_seeder_config(&next_relays);
        self.set_local_relay_persisted(true, actual_port, lan);
        Ok(self.local_relay_status_json())
    }

    pub fn stop_local_relay(&self) -> Value {
        let (stopped_port, saved_lan) = {
            let mut guard = self.local_relay.lock().unwrap();
            let p = guard
                .handle
                .as_ref()
                .map(|h| h.port)
                .unwrap_or(guard.port);
            let lan = guard.lan;
            if let (Some(h), Some(ref rt)) = (guard.handle.take(), guard.runtime.as_ref()) {
                rt.block_on(h.close());
            }
            (p, lan)
        };
        let local_ws = format!("ws://127.0.0.1:{stopped_port}");
        let mut next_relays: Vec<String> = self
            .current_relays()
            .into_iter()
            .filter(|r| !r.eq_ignore_ascii_case(&local_ws))
            .collect();
        if next_relays.is_empty() {
            next_relays = crate::util::DEFAULT_CLI_RELAYS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        self.set_relays(next_relays.clone());
        self.save_relays_to_seeder_config(&next_relays);
        self.set_local_relay_persisted(false, stopped_port, saved_lan);
        self.local_relay_status_json()
    }

    pub fn upsert_published_persisted(
        &self,
        model_id: &str,
        info_hash: &str,
        torrent_path: &Path,
        stage_dir: &Path,
        total_size: u64,
    ) {
        let mut doc = self.load_persisted_ui_state();
        let entry = json!({
            "modelId": model_id,
            "infoHash": info_hash,
            "torrentPath": torrent_path.to_string_lossy(),
            "stageDir": stage_dir.to_string_lossy(),
            "totalSize": total_size,
        });
        if let Some(obj) = doc.as_object_mut() {
            let arr = obj
                .entry("publishedModels")
                .or_insert_with(|| json!([]))
                .as_array_mut();
            if let Some(list) = arr {
                list.retain(|x| {
                    x.get("infoHash").and_then(|v| v.as_str()) != Some(info_hash)
                        && x.get("modelId").and_then(|v| v.as_str()) != Some(model_id)
                });
                list.push(entry);
            }
        }
        self.save_persisted_ui_state(&doc);
    }

    pub fn shared_seed_engine(&self, cfg: &PledgeConfig) -> Result<Arc<crate::engine::Engine>, String> {
        let mut guard = self.seed_engine.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let eng = Arc::new(crate::engine::load_engine(&crate::util::EngineOptions {
            dht: true,
            upload_limit: Some(cfg.upload_limit_bytes),
            download_limit: cfg.download_limit_bytes,
            torrent_port: Some(cfg.bt_port),
            max_conns: Some(cfg.max_conns),
        })?);
        *guard = Some(Arc::clone(&eng));
        Ok(eng)
    }

    pub fn load_secret_key(&self) -> Option<([u8; 32], &'static str)> {
        if let Ok(raw) = std::fs::read_to_string(self.nkey_path()) {
            if let Ok(sec) = crate::bech32::decode_secret_key(&raw) {
                return Some((sec, "file"));
            }
        }
        if let Some(env_val) = crate::util::env_nsec() {
            if let Ok(sec) = crate::bech32::decode_secret_key(&env_val) {
                return Some((sec, "env"));
            }
        }
        None
    }

    pub fn save_secret_key(&self, secret: &[u8; 32]) -> Result<String, String> {
        let nsec = crate::bech32::encode_nsec(secret);
        let path = self.nkey_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config dir: {e}"))?;
        }
        std::fs::write(&path, format!("{nsec}\n"))
            .map_err(|e| format!("Failed to write nKey: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(nsec)
    }

    pub fn nkey_status_json(&self) -> Value {
        let path = self.nkey_path().to_string_lossy().to_string();
        match self.load_secret_key() {
            Some((sec, source)) => {
                let pubkey = nf_core::event::pubkey_from_secret(&sec);
                let npub = crate::bech32::encode_npub(&pubkey).unwrap_or_default();
                json!({
                    "configured": true,
                    "npub": npub,
                    "pubkey": pubkey,
                    "source": source,
                    "path": path,
                })
            }
            None => json!({
                "configured": false,
                "npub": Value::Null,
                "pubkey": Value::Null,
                "source": "none",
                "path": path,
            }),
        }
    }
}

impl Drop for UiState {
    fn drop(&mut self) {
        self.stop_runner();
        self.stop_cross_seed();
        if let Ok(mut seeds) = self.published_seeds.lock() {
            for s in seeds.iter() {
                s.stop();
            }
            seeds.clear();
        }
    }
}

fn fmt_bytes_short(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = n as f64 / 1024.0;
    let mut idx = 0usize;
    while v >= 1024.0 && idx + 1 < units.len() {
        v /= 1024.0;
        idx += 1;
    }
    if v >= 10.0 {
        format!("{v:.0} {}", units[idx])
    } else {
        format!("{v:.1} {}", units[idx])
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Default)]
struct StatsCacheMeta {
    etag: Option<String>,
    fetched_at: u64,
}

enum StatsFetchResult {
    NotModified(Option<String>),
    Updated {
        raw_body: String,
        archives: Vec<Value>,
        etag: Option<String>,
    },
}

fn stats_cache_paths() -> (PathBuf, PathBuf) {
    let dir = crate::util::user_cache_dir(None).join("nostrface");
    (dir.join("stats.json"), dir.join("stats.meta.json"))
}

fn load_stats_disk_cache() -> (Vec<Value>, StatsCacheMeta) {
    let (data_path, meta_path) = stats_cache_paths();
    let meta = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| StatsCacheMeta {
            etag: v.get("etag").and_then(|x| x.as_str()).map(|s| s.to_string()),
            fetched_at: v.get("fetchedAt").and_then(|x| x.as_u64()).unwrap_or(0),
        })
        .unwrap_or_default();
    let items = std::fs::read_to_string(&data_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| {
            crate::pledge::rehydrate_compact_catalog_value(&v)
                .or_else(|| v.get("archives").and_then(|a| a.as_array()).cloned())
        })
        .unwrap_or_default();
    (items, meta)
}

fn save_stats_meta(etag: Option<String>, fetched_at: u64) {
    let (_, meta_path) = stats_cache_paths();
    if let Some(parent) = meta_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let meta = json!({"etag": etag, "fetchedAt": fetched_at});
    if let Ok(text) = serde_json::to_string(&meta) {
        let _ = std::fs::write(meta_path, text);
    }
}

fn save_stats_disk_cache(raw_body: &str, etag: Option<String>, fetched_at: u64) {
    let (data_path, _) = stats_cache_paths();
    if let Some(parent) = data_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(data_path, raw_body);
    save_stats_meta(etag, fetched_at);
}

fn fetch_stats_conditional(url: &str, etag: Option<&str>) -> Result<StatsFetchResult, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut req = agent
        .get(url)
        .header("User-Agent", "nostrface-nf/0.2")
        .header("Accept", "application/json");
    if let Some(tag) = etag.filter(|s| !s.is_empty()) {
        req = req.header("If-None-Match", tag);
    }
    let mut resp = req.call().map_err(|e| format!("fetch {url}: {e}"))?;
    let status = resp.status().as_u16();
    let resp_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if status == 304 {
        return Ok(StatsFetchResult::NotModified(resp_etag));
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} for {url}"));
    }
    let raw_body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("read {url}: {e}"))?;
    let val: Value = serde_json::from_str(&raw_body)
        .map_err(|e| format!("json {url}: {e}"))?;
    let archives = crate::pledge::rehydrate_compact_catalog_value(&val)
        .or_else(|| val.get("archives").and_then(|a| a.as_array()).cloned())
        .unwrap_or_default();
    Ok(StatsFetchResult::Updated {
        raw_body,
        archives,
        etag: resp_etag,
    })
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 16];
    nf_core::event::fill_random_bytes(&mut bytes)
        .expect("OS CSPRNG required for UI session token");
    hex::encode(bytes)
}

/// Load saved custom relays from `seeder.json` at `config_path`, if present and valid.
pub fn load_saved_relays_from_path(config_path: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(config_path).ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    let arr = doc.get("relays")?.as_array()?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in arr {
        let Some(s) = item.as_str() else { continue };
        let url = s.trim().trim_end_matches('/').to_string();
        if (url.starts_with("wss://") || url.starts_with("ws://")) && url.len() > 6 {
            if seen.insert(url.to_ascii_lowercase()) {
                out.push(url);
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Resolve relays for `nf ui` / `nf serve --ui`: explicit CLI `--relay`/`--relays` >
/// `NF_RELAYS`/`OW_RELAYS` env > saved `seeder.json` relays > `DEFAULT_CLI_RELAYS`.
pub fn resolve_ui_relays(args: &crate::args::ParsedArgs) -> Vec<String> {
    let explicit = crate::args::relay_list(args);
    if !explicit.is_empty() {
        return explicit;
    }
    if std::env::var("NF_RELAYS").is_ok() || std::env::var("OW_RELAYS").is_ok() {
        return crate::util::env_relays();
    }
    let cfg_path = default_config_path(None);
    load_saved_relays_from_path(&cfg_path).unwrap_or_else(crate::util::env_relays)
}

fn has_gguf_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("gguf") {
                    return true;
                }
            }
        }
    }
    false
}

fn list_local_models(dir: &Path) -> Vec<Value> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let size_bytes = dir_usage_bytes(p.to_string_lossy().as_ref());
        let is_gguf = has_gguf_file(&p) || name.to_ascii_lowercase().contains("gguf");
        out.push(json!({
            "modelId": name,
            "path": p.to_string_lossy(),
            "sizeBytes": size_bytes,
            "isGguf": is_gguf,
        }));
    }
    out
}

pub fn open_browser(url: &str) {
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F)
    {
        return;
    }
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(trimmed).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(trimmed).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", trimmed])
        .spawn();
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
        body.len()
    )?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_json(stream: &mut TcpStream, status: u16, body: &Value, head_only: bool) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    write_http(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        &payload,
        head_only,
    )
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Handle `/`, `/ui`, and `/api/local/*` requests. Returns `Ok(true)` if handled.
#[allow(clippy::too_many_arguments)]
pub fn try_handle_ui_request(
    stream: &mut TcpStream,
    method: &str,
    pathname: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    ui: &Arc<UiState>,
    get_events: &dyn Fn() -> Result<Vec<ParsedModelEvent>, String>,
    get_cached_events: &dyn Fn() -> Vec<ParsedModelEvent>,
) -> std::io::Result<bool> {
    let head_only = method == "HEAD";

    if (method == "GET" || head_only) && (pathname == "/" || pathname == "/ui" || pathname == "/ui/") {
        let html = ui.render_html();
        write_http(
            stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            html.as_bytes(),
            head_only,
        )?;
        return Ok(true);
    }

    if (method == "GET" || head_only) && (pathname == "/favicon.ico" || pathname == "/favicon.svg") {
        const FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="4" fill="#39ff88"/><rect x="4" y="4" width="16" height="16" rx="2" fill="#07090b"/><rect x="7" y="8.5" width="3" height="3" rx="0.5" fill="#39ff88"/><rect x="14" y="8.5" width="3" height="3" rx="0.5" fill="#39ff88"/><rect x="8.5" y="15" width="7" height="1.8" rx="0.4" fill="#39ff88"/></svg>"##;
        write_http(
            stream,
            200,
            "OK",
            "image/svg+xml",
            FAVICON_SVG,
            head_only,
        )?;
        return Ok(true);
    }

    if !pathname.starts_with("/api/local/") {
        return Ok(false);
    }

    if method == "POST" {
        let provided = headers
            .get("x-nf-token")
            .map(|s| s.trim())
            .unwrap_or("");
        if provided != ui.token {
            write_json(
                stream,
                403,
                &json!({"ok": false, "error": "Missing or invalid X-NF-Token"}),
                false,
            )?;
            return Ok(true);
        }
    }

    match (method, pathname) {
        ("GET" | "HEAD", "/api/local/status") => {
            let cfg = ui.load_pledge_config();
            let used = dir_usage_bytes(&cfg.dir);
            let free = free_disk_bytes(&cfg.dir);
            let local_models = list_local_models(Path::new(&cfg.dir));
            let jobs_raw: Vec<LocalJob> = ui.jobs.lock().unwrap().clone();
            let active_jobs = jobs_raw
                .iter()
                .filter(|j| {
                    matches!(
                        j.status.as_str(),
                        "running" | "downloading" | "scanning" | "seeding"
                    )
                })
                .count();
            let live_swarms = ui.live_seeding_swarms.load(Ordering::Relaxed);
            let live_uploaded = ui.live_uploaded_bytes.load(Ordering::Relaxed);
            let active_seed_jobs = live_swarms.max(
                jobs_raw
                    .iter()
                    .filter(|j| (j.kind == "cross-seed" || j.kind == "seed") && j.status == "seeding")
                    .count(),
            );
            let jobs: Vec<Value> = jobs_raw.iter().map(|j| j.to_json()).collect();

            let events = get_cached_events();
            let catalog_items = ui.merged_catalog_items(&events, true, false);
            let mut immortal: usize = 0;
            let mut vulnerable: usize = 0;
            let mut endangered: usize = 0;
            let mut with_ipfs: usize = 0;
            let mut catalog_bytes: u64 = 0;
            for item in &catalog_items {
                catalog_bytes = catalog_bytes.saturating_add(
                    item.get("totalSize").and_then(|v| v.as_u64()).unwrap_or(0),
                );
                if item
                    .get("ipfsCids")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(false)
                {
                    with_ipfs += 1;
                }
                let seeds = item.get("seeders").and_then(|v| v.as_u64()).unwrap_or(0);
                if seeds >= 10 {
                    immortal += 1;
                } else if seeds >= 3 {
                    vulnerable += 1;
                } else {
                    endangered += 1;
                }
            }

            let local_bytes: u64 = local_models
                .iter()
                .filter_map(|m| m.get("sizeBytes").and_then(|v| v.as_u64()))
                .sum();
            let history = ui.record_seed_sample(active_jobs, local_models.len(), live_uploaded);
            let uptime_secs = now_unix_secs().saturating_sub(ui.started_at);

            let payload = json!({
                "ok": true,
                "os": std::env::consts::OS,
                "endpoint": ui.endpoint,
                "relays": ui.current_relays(),
                "defaultRelays": crate::util::DEFAULT_CLI_RELAYS,
                "localRelay": ui.local_relay_status_json(),
                "nkey": ui.nkey_status_json(),
                "indexedEvents": catalog_items.len(),
                "configPath": ui.config_path.to_string_lossy(),
                "config": config_json(&cfg),
                "diskUsedBytes": used,
                "diskFreeBytes": free,
                "localModels": local_models,
                "jobs": jobs,
                "lastScan": ui.last_scan.lock().unwrap().clone(),
                "runner": ui.runner_status_json(),
                "seedStats": {
                    "uptimeSecs": uptime_secs,
                    "activeJobs": active_jobs,
                    "activeSeedJobs": active_seed_jobs,
                    "uploadedBytes": live_uploaded,
                    "localModelsCount": local_models.len(),
                    "localBytes": local_bytes,
                    "btPort": cfg.bt_port,
                    "maxConns": cfg.max_conns,
                    "uploadLimitBytes": cfg.upload_limit_bytes,
                    "diskBudgetBytes": cfg.disk_budget_bytes,
                    "swarmHealth": {
                        "totalModels": catalog_items.len(),
                        "immortal": immortal,
                        "vulnerable": vulnerable,
                        "endangered": endangered,
                        "withIpfs": with_ipfs,
                        "catalogBytes": catalog_bytes,
                    },
                    "history": history,
                },
            });
            write_json(stream, 200, &payload, head_only)?;
            Ok(true)
        }
        ("GET" | "HEAD", "/api/local/catalog") => {
            let force = query_param(query, "refresh").as_deref() == Some("1");
            let (events, warning) = match get_events() {
                Ok(e) => (e, None),
                Err(err) => (Vec::new(), Some(err)),
            };
            let items = ui.merged_catalog_items(&events, false, force);
            let mut payload = json!({"ok": true, "count": items.len(), "items": items});
            if let Some(w) = warning {
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("warning".into(), json!(w));
                }
            }
            write_json(stream, 200, &payload, head_only)?;
            Ok(true)
        }
        ("GET" | "HEAD", "/api/local/hf-search") => {
            let raw_q = query_param(query, "q")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if raw_q.is_empty() {
                write_json(
                    stream,
                    200,
                    &json!({"ok": true, "count": 0, "items": []}),
                    head_only,
                )?;
                return Ok(true);
            }
            let parsed_args = if query_param(query, "dataset").as_deref() == Some("1") {
                Some(crate::args::parse_args(&["--dataset".to_string()]))
            } else {
                None
            };
            let (clean_id, repo_type, _) =
                crate::hf_fallback::normalize_hf_target(&raw_q, parsed_args.as_ref());
            let q = if raw_q.starts_with("http://")
                || raw_q.starts_with("https://")
                || raw_q.starts_with("datasets/")
                || raw_q.starts_with("models/")
            {
                clean_id.as_str()
            } else {
                raw_q.as_str()
            };

            let cached_events = get_cached_events();
            let local_catalog = ui.merged_catalog_items(&cached_events, true, false);
            let mut seen: std::collections::HashSet<String> = local_catalog
                .iter()
                .filter_map(|it| {
                    it.get("modelId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                })
                .collect();

            let to_ui_item = |imp: &nf_core::hf::HfImport| -> Value {
                let est_slices = if imp.total_size > 0 {
                    imp.total_size.div_ceil(SLICE_TARGET_BYTES).max(1)
                } else {
                    1
                };
                let web_seeds = if imp.web_seed.as_ref().map(|s| !s.is_empty()).unwrap_or(false) {
                    1
                } else {
                    0
                };
                json!({
                    "modelId": imp.model_id,
                    "title": imp.title,
                    "type": imp.repo_type.as_str(),
                    "totalSize": imp.total_size,
                    "fileCount": imp.files.len(),
                    "sliceCount": est_slices,
                    "formats": imp.formats,
                    "seeders": 0,
                    "leechers": 0,
                    "webSeeds": web_seeds,
                    "infoHash": "",
                    "infoHashV2": Value::Null,
                    "ipfsCids": [],
                    "eventId": "",
                    "revision": imp.revision,
                    "upstream": imp.upstream,
                    "createdAt": 0,
                    "archived": false,
                    "source": "hf",
                })
            };

            let mut items: Vec<Value> = Vec::new();
            if clean_id.contains('/')
                && nf_core::hf::is_hf_repo_id(&clean_id)
                && !seen.contains(&clean_id.to_ascii_lowercase())
            {
                if let Ok(imp) = crate::hf_fallback::fetch_hf_upstream_repo(
                    &raw_q,
                    None,
                    true,
                    parsed_args.as_ref(),
                ) {
                    seen.insert(imp.model_id.to_ascii_lowercase());
                    items.push(to_ui_item(&imp));
                }
            }
            let mut warning: Option<String> = None;
            match crate::hf_fallback::search_hf_upstream_repos(
                q,
                repo_type,
                15,
                parsed_args.as_ref(),
            ) {
                Ok(hits) => {
                    for imp in hits {
                        if seen.insert(imp.model_id.to_ascii_lowercase()) {
                            items.push(to_ui_item(&imp));
                        }
                    }
                }
                Err(e) if items.is_empty() => {
                    warning = Some(e);
                }
                Err(_) => {}
            }
            let mut payload = json!({"ok": true, "count": items.len(), "items": items});
            if let Some(w) = warning {
                payload["warning"] = json!(w);
            }
            write_json(stream, 200, &payload, head_only)?;
            Ok(true)
        }
        ("GET" | "HEAD", "/api/local/slices") => {
            let Some(raw_id) = query_param(query, "id").filter(|s| !s.trim().is_empty()) else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "Missing ?id=<org/repo>"}),
                    head_only,
                )?;
                return Ok(true);
            };
            let (clean_id, _, _) = crate::hf_fallback::normalize_hf_target(&raw_id, None);
            let model_id = if clean_id.is_empty() {
                raw_id.clone()
            } else {
                clean_id
            };
            let want = model_id.to_ascii_lowercase();
            let events = get_events().unwrap_or_default();
            let mut found = events
                .into_iter()
                .filter(|e| e.model_id.to_ascii_lowercase() == want)
                .max_by_key(|e| e.event.created_at);
            let mut from_hf = false;
            let relays = ui.current_relays();
            if found.is_none() && !relays.is_empty() {
                if let Ok(direct) = crate::relay::query_model_events(
                    &crate::relay::PoolTransport,
                    &relays,
                    json!({"#d": [&model_id], "limit": 10}),
                    6_000,
                ) {
                    found = direct
                        .into_iter()
                        .filter(|e| e.model_id.to_ascii_lowercase() == want)
                        .max_by_key(|e| e.event.created_at);
                }
            }
            if found.is_none() && !crate::hf_fallback::is_upstream_disabled(None) {
                if let Ok(imp) =
                    crate::hf_fallback::fetch_hf_upstream_repo(&raw_id, None, false, None)
                {
                    let (synth, _) = crate::hf_fallback::hf_import_to_synthetic_event(&imp);
                    found = Some(synth);
                    from_hf = true;
                }
            }
            let Some(ev) = found else {
                write_json(
                    stream,
                    404,
                    &json!({"ok": false, "error": format!("Model {model_id} not found on relays or Hugging Face")}),
                    head_only,
                )?;
                return Ok(true);
            };
            let slices: Vec<Value> = partition_model_slices(&ev.files, None)
                .into_iter()
                .map(|s| {
                    json!({
                        "id": s.id,
                        "index": s.index,
                        "totalSize": s.total_size,
                        "fileCount": s.files.len(),
                    })
                })
                .collect();
            write_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "modelId": ev.model_id,
                    "archived": !from_hf,
                    "source": if from_hf { "hf" } else { "relay" },
                    "slices": slices,
                }),
                head_only,
            )?;
            Ok(true)
        }
        ("GET" | "HEAD", "/api/local/scan") => {
            let roots = discover_default_scan_roots();
            let events = get_events().unwrap_or_default();
            let mut cache = ui.hash_cache.lock().unwrap();
            let (by_hash, summary) =
                scan_local_stores_with_cache(&roots, &events, Some(&mut cache));
            drop(cache);

            let mut matched: Vec<Value> = Vec::new();
            let mut seen_hashes = std::collections::HashSet::new();
            let mut matched_file_hashes = std::collections::HashSet::new();
            for ev in &events {
                if ev.files.is_empty() || !seen_hashes.insert(ev.info_hash_hex.to_lowercase()) {
                    continue;
                }
                let mut sources = std::collections::HashSet::new();
                let mut complete = true;
                for f in &ev.files {
                    match f
                        .sha256
                        .as_ref()
                        .and_then(|h| by_hash.get(&h.to_lowercase()))
                    {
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
                    for f in &ev.files {
                        if let Some(h) = &f.sha256 {
                            matched_file_hashes.insert(h.to_ascii_lowercase());
                        }
                    }
                    matched.push(json!({
                        "modelId": ev.model_id,
                        "infoHash": ev.info_hash_hex,
                        "totalSize": ev.total_size,
                        "sources": sources.into_iter().collect::<Vec<_>>(),
                    }));
                }
            }
            let ollama_models = discover_ollama_models(&roots, &matched_file_hashes);
            let scan_payload = json!({
                "ok": true,
                "rootsScanned": roots.iter().map(|r| json!({"kind": r.kind, "dir": r.dir})).collect::<Vec<_>>(),
                "filesVisited": summary.files_visited,
                "matched": matched,
                "ollamaModels": ollama_models,
            });
            *ui.last_scan.lock().unwrap() = Some(scan_payload.clone());
            write_json(stream, 200, &scan_payload, head_only)?;
            Ok(true)
        }
        ("POST", "/api/local/pull") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let Some(raw_model_id) = req
                .get("modelId")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "modelId is required"}),
                    false,
                )?;
                return Ok(true);
            };
            let is_dataset = req
                .get("dataset")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pull_args = if is_dataset {
                Some(crate::args::parse_args(&["--dataset".to_string()]))
            } else {
                None
            };
            let (clean_id, _, _) =
                crate::hf_fallback::normalize_hf_target(&raw_model_id, pull_args.as_ref());
            let model_id = if clean_id.is_empty() {
                raw_model_id.clone()
            } else {
                clean_id
            };
            let slice = req
                .get("slice")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let want_publish = req
                .get("publish")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let encoded_nsec = if want_publish && slice.is_none() {
                ui.load_secret_key()
                    .map(|(sk, _)| crate::bech32::encode_nsec(&sk))
            } else {
                None
            };
            let auto_publish = encoded_nsec.is_some();

            let cfg = ui.load_pledge_config();
            let dest = Path::new(&cfg.dir)
                .join(sanitize_model_folder(&model_id))
                .to_string_lossy()
                .to_string();
            let job_id = ui.push_job(
                "pull",
                &model_id,
                slice.clone(),
                &format!("Pulling into {dest}"),
            );
            let ui_bg = Arc::clone(ui);
            let relays = ui.current_relays();
            let model_bg = model_id.clone();
            std::thread::spawn(move || {
                let mut sink = Vec::new();
                let archived_seeded = Arc::new(AtomicBool::new(false));
                let archived_seeded_cb = Arc::clone(&archived_seeded);
                let ui_cb = Arc::clone(&ui_bg);
                let cfg_cb = cfg.clone();
                let model_cb = model_bg.clone();
                let res = crate::download::run_download_with_opts(
                    &DownloadInput {
                        model_id: raw_model_id,
                        dir: dest.clone(),
                        relays,
                        revision: None,
                        slice,
                        slice_target_bytes: None,
                        authors: Vec::new(),
                        p2p: true,
                        no_default_trackers: false,
                        peer_timeout_ms: Some(15_000),
                        stall_timeout_ms: Some(60_000),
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
                    crate::download::DownloadExtraOptions {
                        args: pull_args.as_ref(),
                        no_upstream: false,
                        hf_mirrors: crate::hf_fallback::resolve_hf_mirrors(None),
                        publish: auto_publish,
                        nsec: encoded_nsec,
                        on_published: Some(Box::new(
                            move |tor, torrent_path, stage_dir, total_size| {
                                ui_cb.upsert_published_persisted(
                                    &model_cb,
                                    &tor.info_hash_v1,
                                    torrent_path,
                                    stage_dir,
                                    total_size,
                                );
                                *ui_cb.stats_cache.lock().unwrap() = None;
                                let trackers: Vec<String> = nf_core::trackers::DEFAULT_TRACKERS
                                    .iter()
                                    .map(|s| s.to_string())
                                    .collect();
                                if let Ok(eng) = ui_cb.shared_seed_engine(&cfg_cb) {
                                    if let Ok(handle) = eng.start_seed_rqbit(
                                        &tor.info_hash_v1,
                                        tor.torrent.clone(),
                                        stage_dir,
                                        trackers,
                                    ) {
                                        ui_cb.published_seeds.lock().unwrap().push(handle);
                                        ui_cb
                                            .live_seeding_swarms
                                            .fetch_add(1, Ordering::Relaxed);
                                        archived_seeded_cb.store(true, Ordering::Relaxed);
                                        let short_ih: String =
                                            tor.info_hash_v1.chars().take(12).collect();
                                        ui_cb.update_job(
                                            job_id,
                                            "seeding",
                                            format!(
                                                "Archived from HF & seeding {model_cb} ({short_ih})"
                                            ),
                                        );
                                    }
                                }
                            },
                        )),
                    },
                    &crate::relay::PoolTransport,
                    &mut sink,
                );
                match res {
                    Ok(0) => {
                        if !archived_seeded.load(Ordering::Relaxed) {
                            ui_bg.update_job(
                                job_id,
                                "completed",
                                format!("SHA-256 verified at {dest}"),
                            );
                        }
                    }
                    Ok(code) => {
                        ui_bg.update_job(job_id, "error", format!("Exited with status {code}"))
                    }
                    Err(e) => ui_bg.update_job(job_id, "error", e.0),
                }
            });
            write_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "jobId": job_id,
                    "modelId": model_id,
                    "autoArchive": auto_publish,
                }),
                false,
            )?;
            Ok(true)
        }
        ("POST", "/api/local/cross-seed") => {
            ui.set_cross_seed_persisted(true);
            let job_id = start_cross_seed_bg(ui);
            write_json(stream, 200, &json!({"ok": true, "jobId": job_id}), false)?;
            Ok(true)
        }
        ("POST", "/api/local/cross-seed/stop") => {
            ui.set_cross_seed_persisted(false);
            let stopped = ui.stop_cross_seed();
            ui.remove_jobs_by_kind("cross-seed");
            ui.live_seeding_swarms.store(0, Ordering::Relaxed);
            write_json(stream, 200, &json!({"ok": true, "stopped": stopped}), false)?;
            Ok(true)
        }
        ("POST", "/api/local/jobs/dismiss") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let removed = req
                .get("id")
                .and_then(|v| v.as_u64())
                .map(|id| ui.remove_job(id))
                .unwrap_or(false);
            write_json(stream, 200, &json!({"ok": true, "removed": removed}), false)?;
            Ok(true)
        }
        ("POST", "/api/local/run") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let Some(model_id) = req
                .get("modelId")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "modelId is required"}),
                    false,
                )?;
                return Ok(true);
            };
            let runtime = req
                .get("runtime")
                .and_then(|v| v.as_str())
                .unwrap_or("auto")
                .to_string();
            let valid_rts = ["auto", "llama-server", "llama-cli", "mlx-lm", "vllm", "ollama"];
            if !valid_rts.contains(&runtime.as_str()) {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": format!("Invalid runtime: {runtime}")}),
                    false,
                )?;
                return Ok(true);
            }
            let port = req
                .get("port")
                .and_then(|v| v.as_u64())
                .map(|p| p.clamp(1024, 65535) as u16)
                .unwrap_or(8080);

            ui.stop_runner();
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("nf"));
            let cfg = ui.load_pledge_config();
            let mut cmd = Command::new(exe);
            cmd.arg("run")
                .arg(&model_id)
                .arg("--runtime")
                .arg(&runtime)
                .arg("--port")
                .arg(port.to_string())
                .arg("--dir")
                .arg(&cfg.dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for r in ui.current_relays() {
                cmd.arg("--relay").arg(r);
            }
            match cmd.spawn() {
                Ok(child) => {
                    let pid = child.id();
                    *ui.runner.lock().unwrap() = Some(RunnerHandle {
                        model_id: model_id.clone(),
                        runtime: runtime.clone(),
                        port,
                        child,
                    });
                    write_json(
                        stream,
                        200,
                        &json!({
                            "ok": true,
                            "modelId": model_id,
                            "runtime": runtime,
                            "port": port,
                            "pid": pid,
                            "endpoint": loopback_endpoint(port),
                        }),
                        false,
                    )?;
                }
                Err(e) => {
                    write_json(
                        stream,
                        500,
                        &json!({"ok": false, "error": format!("Failed to spawn nf run: {e}")}),
                        false,
                    )?;
                }
            }
            Ok(true)
        }
        ("POST", "/api/local/run/stop") => {
            let stopped = ui.stop_runner();
            write_json(stream, 200, &json!({"ok": true, "stopped": stopped}), false)?;
            Ok(true)
        }
        ("POST", "/api/local/pledge") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let mut cfg = ui.load_pledge_config();
            if let Some(d) = req.get("diskBudgetBytes").and_then(|v| v.as_u64()) {
                cfg.disk_budget_bytes = d.max(1024 * 1024 * 1024);
            }
            if let Some(u) = req.get("uploadLimitBytes").and_then(|v| v.as_u64()) {
                cfg.upload_limit_bytes = u.max(64 * 1024);
            }
            if let Some(cs) = req.get("includeCrossSeed").and_then(|v| v.as_bool()) {
                cfg.include_cross_seed = cs;
            }
            let prev_autostart = cfg.auto_start;
            if let Some(a) = req.get("autoStart").and_then(|v| v.as_bool()) {
                cfg.auto_start = a;
            }
            if let Some(parent) = ui.config_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(
                &ui.config_path,
                serde_json::to_string_pretty(&config_json(&cfg)).unwrap_or_default(),
            ) {
                write_json(
                    stream,
                    500,
                    &json!({"ok": false, "error": format!("Failed to save config: {e}")}),
                    false,
                )?;
                return Ok(true);
            }
            let mut startup_info = Value::Null;
            if cfg.auto_start && !prev_autostart {
                startup_info = install_autostart(&cfg, None).json();
            } else if !cfg.auto_start && prev_autostart {
                let removed = uninstall_autostart(ui.config_path.to_string_lossy().as_ref(), None);
                let _ = std::fs::write(
                    &ui.config_path,
                    serde_json::to_string_pretty(&config_json(&cfg)).unwrap_or_default(),
                );
                startup_info = json!({"uninstalled": true, "removed": removed});
            }
            write_json(
                stream,
                200,
                &json!({"ok": true, "config": config_json(&cfg), "startup": startup_info}),
                false,
            )?;
            Ok(true)
        }
        ("POST", "/api/local/relays") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let reset = req.get("reset").and_then(|v| v.as_bool()).unwrap_or(false);
            let cleaned: Vec<String> = if reset {
                crate::util::DEFAULT_CLI_RELAYS
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            } else {
                let Some(arr) = req.get("relays").and_then(|v| v.as_array()) else {
                    write_json(
                        stream,
                        400,
                        &json!({"ok": false, "error": "relays array is required"}),
                        false,
                    )?;
                    return Ok(true);
                };
                let mut out: Vec<String> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for item in arr {
                    let Some(raw) = item.as_str() else {
                        write_json(
                            stream,
                            400,
                            &json!({"ok": false, "error": "Each relay must be a string URL"}),
                            false,
                        )?;
                        return Ok(true);
                    };
                    let url = raw.trim().trim_end_matches('/').to_string();
                    if !(url.starts_with("wss://") || url.starts_with("ws://")) || url.len() <= 6 {
                        write_json(
                            stream,
                            400,
                            &json!({"ok": false, "error": format!("Invalid relay URL (must start with wss:// or ws://): {raw}")}),
                            false,
                        )?;
                        return Ok(true);
                    }
                    let key = url.to_ascii_lowercase();
                    if seen.insert(key) {
                        out.push(url);
                    }
                }
                if out.is_empty() {
                    write_json(
                        stream,
                        400,
                        &json!({"ok": false, "error": "At least one relay is required"}),
                        false,
                    )?;
                    return Ok(true);
                }
                out
            };
            ui.set_relays(cleaned.clone());
            let mut cfg = ui.load_pledge_config();
            cfg.relays = cleaned.clone();
            if let Some(parent) = ui.config_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(
                &ui.config_path,
                serde_json::to_string_pretty(&config_json(&cfg)).unwrap_or_default(),
            ) {
                write_json(
                    stream,
                    500,
                    &json!({"ok": false, "error": format!("Failed to save relays to config: {e}")}),
                    false,
                )?;
                return Ok(true);
            }
            write_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "relays": cleaned,
                    "defaultRelays": crate::util::DEFAULT_CLI_RELAYS,
                }),
                false,
            )?;
            Ok(true)
        }
        ("POST", "/api/local/relay/toggle") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let enabled = req
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let port = req
                .get("port")
                .and_then(|v| v.as_u64())
                .filter(|&p| (1..=65535).contains(&p))
                .map(|p| p as u16)
                .unwrap_or(DEFAULT_LOCAL_RELAY_PORT);
            let lan = req.get("lan").and_then(|v| v.as_bool()).unwrap_or(false);
            if enabled {
                match ui.start_local_relay(port, lan) {
                    Ok(status) => {
                        write_json(
                            stream,
                            200,
                            &json!({
                                "ok": true,
                                "localRelay": status,
                                "relays": ui.current_relays(),
                            }),
                            false,
                        )?;
                    }
                    Err(e) => {
                        write_json(stream, 500, &json!({"ok": false, "error": e}), false)?;
                    }
                }
            } else {
                let status = ui.stop_local_relay();
                write_json(
                    stream,
                    200,
                    &json!({
                        "ok": true,
                        "localRelay": status,
                        "relays": ui.current_relays(),
                    }),
                    false,
                )?;
            }
            Ok(true)
        }
        ("POST", "/api/local/relay/sync") => {
            match start_local_relay_catalog_sync(ui) {
                Ok(job_id) => {
                    write_json(
                        stream,
                        200,
                        &json!({
                            "ok": true,
                            "jobId": job_id,
                            "localRelay": ui.local_relay_status_json(),
                        }),
                        false,
                    )?;
                }
                Err(e) => {
                    write_json(stream, 400, &json!({"ok": false, "error": e}), false)?;
                }
            }
            Ok(true)
        }
        ("POST", "/api/local/nkey/generate") => {
            let secret = match nf_core::event::generate_secret_key() {
                Ok(s) => s,
                Err(e) => {
                    write_json(stream, 500, &json!({"ok": false, "error": e}), false)?;
                    return Ok(true);
                }
            };
            let pubkey = nf_core::event::pubkey_from_secret(&secret);
            let npub = crate::bech32::encode_npub(&pubkey).unwrap_or_default();
            match ui.save_secret_key(&secret) {
                Ok(nsec) => {
                    write_json(
                        stream,
                        200,
                        &json!({
                            "ok": true,
                            "configured": true,
                            "npub": npub,
                            "pubkey": pubkey,
                            "nsec": nsec,
                            "source": "file",
                            "path": ui.nkey_path().to_string_lossy(),
                        }),
                        false,
                    )?;
                }
                Err(e) => {
                    write_json(stream, 500, &json!({"ok": false, "error": e}), false)?;
                }
            }
            Ok(true)
        }
        ("POST", "/api/local/nkey/import") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let Some(raw) = req.get("nsec").and_then(|v| v.as_str()) else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "nsec is required"}),
                    false,
                )?;
                return Ok(true);
            };
            let secret = match crate::bech32::decode_secret_key(raw) {
                Ok(s) => s,
                Err(e) => {
                    write_json(stream, 400, &json!({"ok": false, "error": e}), false)?;
                    return Ok(true);
                }
            };
            let pubkey = nf_core::event::pubkey_from_secret(&secret);
            let npub = crate::bech32::encode_npub(&pubkey).unwrap_or_default();
            match ui.save_secret_key(&secret) {
                Ok(_) => {
                    write_json(
                        stream,
                        200,
                        &json!({
                            "ok": true,
                            "configured": true,
                            "npub": npub,
                            "pubkey": pubkey,
                            "source": "file",
                            "path": ui.nkey_path().to_string_lossy(),
                        }),
                        false,
                    )?;
                }
                Err(e) => {
                    write_json(stream, 500, &json!({"ok": false, "error": e}), false)?;
                }
            }
            Ok(true)
        }
        ("POST", "/api/local/nkey/export") => {
            let Some((secret, source)) = ui.load_secret_key() else {
                write_json(
                    stream,
                    404,
                    &json!({"ok": false, "error": "No Nostr key configured"}),
                    false,
                )?;
                return Ok(true);
            };
            let pubkey = nf_core::event::pubkey_from_secret(&secret);
            let npub = crate::bech32::encode_npub(&pubkey).unwrap_or_default();
            let nsec = crate::bech32::encode_nsec(&secret);
            write_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "nsec": nsec,
                    "npub": npub,
                    "pubkey": pubkey,
                    "source": source,
                }),
                false,
            )?;
            Ok(true)
        }
        ("POST", "/api/local/nkey/clear") => {
            let path = ui.nkey_path();
            if path.exists() {
                if let Err(e) = std::fs::remove_file(&path) {
                    write_json(
                        stream,
                        500,
                        &json!({"ok": false, "error": format!("Failed to remove nKey: {e}")}),
                        false,
                    )?;
                    return Ok(true);
                }
            }
            write_json(
                stream,
                200,
                &json!({"ok": true, "nkey": ui.nkey_status_json()}),
                false,
            )?;
            Ok(true)
        }
        ("POST", "/api/local/publish-ollama") => {
            let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let Some(model_id) = req
                .get("modelId")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "modelId is required"}),
                    false,
                )?;
                return Ok(true);
            };
            if model_id.contains("..")
                || model_id.starts_with('/')
                || !model_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
            {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "Invalid modelId (use letters, numbers, '/', '-', '_', '.')"}),
                    false,
                )?;
                return Ok(true);
            }
            let Some(sha256) = req
                .get("sha256")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "Valid 64-hex sha256 is required"}),
                    false,
                )?;
                return Ok(true);
            };
            let Some((secret, _)) = ui.load_secret_key() else {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "Configure or generate a Nostr key (nKey) first"}),
                    false,
                )?;
                return Ok(true);
            };
            let relays = ui.current_relays();
            if relays.is_empty() {
                write_json(
                    stream,
                    400,
                    &json!({"ok": false, "error": "At least one relay is required to publish"}),
                    false,
                )?;
                return Ok(true);
            }
            let roots = discover_default_scan_roots();
            let Some(blob_path) = find_ollama_blob_by_sha(&roots, &sha256) else {
                write_json(
                    stream,
                    404,
                    &json!({"ok": false, "error": "Ollama blob not found on disk"}),
                    false,
                )?;
                return Ok(true);
            };
            let cfg = ui.load_pledge_config();
            let job_id = ui.push_job(
                "publish",
                &model_id,
                None,
                "Hashing GGUF & building BEP-47/52 torrent…",
            );
            let ui_bg = Arc::clone(ui);
            let model_bg = model_id.clone();
            std::thread::spawn(move || {
                let res = publish_and_seed_ollama_blob(
                    &ui_bg,
                    &cfg,
                    &relays,
                    &secret,
                    &model_bg,
                    &blob_path,
                    job_id,
                );
                if let Err(e) = res {
                    ui_bg.update_job(job_id, "error", e);
                }
            });
            write_json(
                stream,
                200,
                &json!({"ok": true, "jobId": job_id, "modelId": model_id}),
                false,
            )?;
            Ok(true)
        }
        _ => {
            write_json(
                stream,
                404,
                &json!({"ok": false, "error": format!("Unknown local endpoint: {pathname}")}),
                head_only,
            )?;
            Ok(true)
        }
    }
}



fn find_ollama_blob_by_sha(roots: &[crate::cross_seed::ScanRoot], sha256: &str) -> Option<PathBuf> {
    let want_dash = format!("sha256-{sha256}");
    #[cfg(not(windows))]
    let want_colon = format!("sha256:{sha256}");
    for root in roots {
        if root.kind != "ollama" {
            continue;
        }
        let base = Path::new(&root.dir);
        let p_dash = base.join(&want_dash);
        if p_dash.is_file() {
            return Some(p_dash);
        }
        #[cfg(not(windows))]
        {
            let p_colon = base.join(&want_colon);
            if p_colon.is_file() {
                return Some(p_colon);
            }
        }
    }
    None
}

fn create_symlink_or_hardlink(src: &Path, dst: &Path) -> std::io::Result<()> {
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

fn publish_and_seed_ollama_blob(
    ui: &Arc<UiState>,
    cfg: &PledgeConfig,
    relays: &[String],
    secret: &[u8; 32],
    model_id: &str,
    blob_path: &Path,
    job_id: u64,
) -> Result<(), String> {
    use crate::relay::RelayTransport;

    let slug = sanitize_model_folder(model_id);
    let stage_dir = Path::new(&cfg.dir).join(".publish").join(&slug);
    std::fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("Failed to create staging dir: {e}"))?;
    let gguf_name = format!("{slug}.gguf");
    let link_path = stage_dir.join(&gguf_name);
    if link_path.exists() || std::fs::symlink_metadata(&link_path).is_ok() {
        let _ = std::fs::remove_file(&link_path);
    }
    create_symlink_or_hardlink(blob_path, &link_path).map_err(|e| {
        format!(
            "Failed to link Ollama blob: {}",
            crate::util::format_cross_drive_link_error(blob_path, &link_path, &e)
        )
    })?;

    let file_size = std::fs::metadata(&link_path)
        .map_err(|e| format!("Failed to stat blob: {e}"))?
        .len();
    let piece_length: usize = if file_size <= 512 * 1024 * 1024 {
        262_144
    } else if file_size <= 4 * 1024 * 1024 * 1024 {
        1_048_576
    } else {
        4_194_304
    };
    let trackers: Vec<String> = nf_core::trackers::DEFAULT_TRACKERS
        .iter()
        .map(|s| s.to_string())
        .collect();

    let options = nf_core::hybrid::HybridTorrentOptions {
        name: slug.clone(),
        files: vec![nf_core::hybrid::HybridFileSource {
            path: gguf_name.clone(),
            source: nf_core::hybrid::FileSource::Path(link_path.clone()),
            length: Some(file_size as usize),
        }],
        piece_length,
        trackers: trackers.clone(),
        url_list: Vec::new(),
        comment: Some(format!("Published from local Ollama model via nf ui ({model_id})")),
        created_by: None,
        creation_date: nf_core::hybrid::CreationDate::Now,
        private: false,
        pad_last_file: true,
        sha256: true,
        ..Default::default()
    };
    let torrent = nf_core::hybrid::create_hybrid_torrent(&options)
        .map_err(|e| format!("Torrent build failed: {e}"))?;

    let torrent_path = stage_dir.join(format!("{slug}.torrent"));
    std::fs::write(&torrent_path, &torrent.torrent)
        .map_err(|e| format!("Failed to write .torrent: {e}"))?;

    ui.update_job(
        job_id,
        "running",
        format!("Publishing kind:2003 event to {} relay(s)…", relays.len()),
    );

    let event_input = nf_core::nip35::ModelPublishInput {
        title: model_id.to_string(),
        model_id: model_id.to_string(),
        info_hash_hex: torrent.info_hash_v1.clone(),
        info_hash_v2_hex: Some(torrent.info_hash_v2.clone()),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        formats: vec!["gguf".to_string()],
        total_size: Some(file_size),
        trackers: trackers.clone(),
        license: None,
        architecture: None,
        quantization: None,
        params: None,
        files: torrent
            .files
            .iter()
            .map(|f| nf_core::nip35::ModelFile {
                name: f.path.clone(),
                size: f.length as u64,
                sha256: f.sha256.clone(),
                pieces_root: f.pieces_root.clone(),
            })
            .collect(),
        web_seeds: Vec::new(),
        flat_web_seeds: Vec::new(),
        ipfs_cids: Vec::new(),
        categories: vec!["ollama".to_string()],
        description: Some(format!("Community-published Ollama GGUF ({model_id})")),
        seeders: Some(1),
        leechers: Some(0),
        created_at: None,
    };
    let event = nf_core::nip35::create_model_event(&event_input, secret)
        .map_err(|e| format!("Event signing failed: {e}"))?;
    let pub_res = crate::relay::PoolTransport
        .publish(relays, 30_000, &event)
        .map_err(|e| format!("Relay publish failed: {e}"))?;
    let accepted_count = pub_res.accepted_by.len();
    if !pub_res.accepted || accepted_count == 0 {
        return Err(format!(
            "No relay accepted event ({} rejected)",
            pub_res.rejected_by.len()
        ));
    }

    ui.upsert_published_persisted(
        model_id,
        &torrent.info_hash_v1,
        &torrent_path,
        &stage_dir,
        file_size,
    );

    ui.update_job(
        job_id,
        "running",
        format!(
            "Published to {accepted_count}/{} relays · starting BitTorrent seeder…",
            relays.len()
        ),
    );

    let engine = ui
        .shared_seed_engine(cfg)
        .map_err(|e| format!("Published, but torrent engine failed to start: {e}"))?;

    let handle = engine
        .start_seed_rqbit(
            &torrent.info_hash_v1,
            torrent.torrent.clone(),
            &stage_dir,
            trackers,
        )
        .map_err(|e| format!("Published to relays, but seeding failed: {e}"))?;

    ui.published_seeds.lock().unwrap().push(handle);
    ui.live_seeding_swarms.fetch_add(1, Ordering::Relaxed);
    *ui.stats_cache.lock().unwrap() = None;

    let short_ih: String = torrent.info_hash_v1.chars().take(12).collect();
    ui.update_job(
        job_id,
        "seeding",
        format!(
            "Published to {accepted_count}/{} relays · seeding {model_id} ({short_ih})",
            relays.len()
        ),
    );
    Ok(())
}

fn format_ollama_manifest_name(rel: &Path) -> Option<String> {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(|s| s.to_string()))
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let tag = parts.last()?.clone();
    let head = &parts[..parts.len() - 1];
    let repo = if head.len() >= 3 && head[0] == "registry.ollama.ai" && head[1] == "library" {
        head[2..].join("/")
    } else if head.len() >= 2 && head[0] == "registry.ollama.ai" {
        head[1..].join("/")
    } else {
        head.join("/")
    };
    Some(format!("{repo}:{tag}"))
}

fn walk_ollama_manifests(
    root: &Path,
    dir: &Path,
    matched_hashes: &std::collections::HashSet<String>,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<Value>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if p.is_dir() {
            walk_ollama_manifests(root, &p, matched_hashes, seen, out);
            continue;
        }
        if !p.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(root) else {
            continue;
        };
        let Some(display_name) = format_ollama_manifest_name(rel) else {
            continue;
        };
        let Ok(raw) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(layers) = doc.get("layers").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut total_size: u64 = doc
            .get("config")
            .and_then(|c| c.get("size"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let mut primary_sha: Option<String> = None;
        let mut fallback_sha: Option<(u64, String)> = None;
        let mut matched_on_relays = false;
        for layer in layers {
            let sz = layer.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            total_size = total_size.saturating_add(sz);
            let digest = layer
                .get("digest")
                .and_then(|v| v.as_str())
                .and_then(|d| d.strip_prefix("sha256:").or_else(|| d.strip_prefix("sha256-")))
                .map(|h| h.to_ascii_lowercase());
            let media_type = layer.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(h) = digest {
                if matched_hashes.contains(&h) {
                    matched_on_relays = true;
                }
                if media_type == "application/vnd.ollama.image.model" {
                    primary_sha = Some(h);
                } else if fallback_sha.as_ref().map(|(s, _)| sz > *s).unwrap_or(true) {
                    fallback_sha = Some((sz, h));
                }
            }
        }
        let sha256 = primary_sha
            .or_else(|| fallback_sha.map(|(_, h)| h))
            .unwrap_or_default();
        if !seen.insert(display_name.to_ascii_lowercase()) {
            continue;
        }
        out.push(json!({
            "name": display_name,
            "totalSize": total_size,
            "sha256": sha256,
            "matchedOnRelays": matched_on_relays,
        }));
    }
}

fn discover_ollama_models(
    roots: &[crate::cross_seed::ScanRoot],
    matched_hashes: &std::collections::HashSet<String>,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut visited_dirs = std::collections::HashSet::new();
    for root in roots {
        if root.kind != "ollama" {
            continue;
        }
        let Some(manifests_dir) = Path::new(&root.dir).parent().map(|p| p.join("manifests")) else {
            continue;
        };
        let resolved = crate::util::clean_canonicalize(&manifests_dir).unwrap_or(manifests_dir);
        if !resolved.is_dir() || !visited_dirs.insert(resolved.clone()) {
            continue;
        }
        walk_ollama_manifests(&resolved, &resolved, matched_hashes, &mut seen, &mut out);
    }
    out.sort_by(|a, b| {
        let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        na.cmp(nb)
    });
    out
}

pub fn start_cross_seed_bg(ui: &Arc<UiState>) -> u64 {
    let cfg = ui.load_pledge_config();
    ui.stop_cross_seed();
    ui.remove_jobs_by_kind("cross-seed");
    let stop_flag = Arc::new(AtomicBool::new(false));
    *ui.cross_seed_stop.lock().unwrap() = Some(Arc::clone(&stop_flag));
    let job_id = ui.push_job(
        "cross-seed",
        "Local Model Caches",
        None,
        "Scanning Ollama / LM Studio / HF caches…",
    );
    ui.update_job(
        job_id,
        "scanning",
        "Scanning Ollama / LM Studio / HF caches…".into(),
    );
    let ui_bg = Arc::clone(ui);
    let relays = ui.current_relays();
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let input = CrossSeedInput {
            auto: true,
            dirs: vec![cfg.dir.clone()],
            staging_dir: None,
            relays,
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
        };
        match cross_seed_launch(&input, &crate::relay::PoolTransport, &mut sink) {
            Err(e) => {
                if stop_flag.load(Ordering::Relaxed) {
                    ui_bg.remove_job(job_id);
                } else {
                    ui_bg.update_job(job_id, "error", e.0);
                }
            }
            Ok(mut session) => {
                if stop_flag.load(Ordering::Relaxed) {
                    ui_bg.remove_job(job_id);
                    return;
                }
                let seeded_names: Vec<String> = session
                    .results_snapshot()
                    .iter()
                    .filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("seeding"))
                    .filter_map(|r| {
                        r.get("modelId")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect();
                let seeding_count = session.seeding_count();
                ui_bg
                    .live_seeding_swarms
                    .store(seeding_count, Ordering::Relaxed);
                if session.is_done() {
                    ui_bg.update_job(
                        job_id,
                        "completed",
                        "Scan complete · 0 local caches found to seed".into(),
                    );
                    return;
                }
                let label = if seeded_names.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", seeded_names.join(", "))
                };
                if seeding_count > 0 {
                    ui_bg.update_job(
                        job_id,
                        "seeding",
                        format!(
                            "Seeding {seeding_count} swarm{}{label} · 0 B uploaded",
                            if seeding_count == 1 { "" } else { "s" }
                        ),
                    );
                } else {
                    ui_bg.update_job(
                        job_id,
                        "watching",
                        "Scan complete · 0 complete relay matches yet (watching every 30m)".into(),
                    );
                }

                let res = session.watch_loop_until(
                    &crate::relay::PoolTransport,
                    &mut sink,
                    &stop_flag,
                    |swarms, uploaded| {
                        ui_bg.live_seeding_swarms.store(swarms, Ordering::Relaxed);
                        ui_bg
                            .live_uploaded_bytes
                            .store(uploaded, Ordering::Relaxed);
                        if swarms > 0 {
                            ui_bg.update_job(
                                job_id,
                                "seeding",
                                format!(
                                    "Seeding {swarms} swarm{}{label} · {} uploaded",
                                    if swarms == 1 { "" } else { "s" },
                                    fmt_bytes_short(uploaded)
                                ),
                            );
                        }
                    },
                );
                ui_bg.live_seeding_swarms.store(0, Ordering::Relaxed);
                if stop_flag.load(Ordering::Relaxed) {
                    ui_bg.remove_job(job_id);
                } else {
                    match res {
                        Ok(0) => {
                            ui_bg.update_job(job_id, "completed", "Cross-seed finished".into())
                        }
                        Ok(code) => {
                            ui_bg.update_job(job_id, "error", format!("Cross-seed exited {code}"))
                        }
                        Err(e) => ui_bg.update_job(job_id, "error", e.0),
                    }
                }
            }
        }
    });
    job_id
}

pub fn start_local_relay_catalog_sync(ui: &Arc<UiState>) -> Result<u64, String> {
    let (ingester, syncing_flag) = {
        let mut guard = ui.local_relay.lock().unwrap();
        let Some(ing) = guard.handle.as_ref().map(|h| h.ingester()) else {
            return Err("Start the Local Relay first before mirroring the public catalog.".into());
        };
        if guard.syncing.swap(true, Ordering::AcqRel) {
            return Err("Catalog mirror sync is already in progress.".into());
        }
        guard.last_sync_error = None;
        (ing, Arc::clone(&guard.syncing))
    };

    let job_id = ui.push_job(
        "relay-sync",
        "Local SQLite Relay Mirror",
        None,
        "Downloading gzipped /snapshot.json from NostrFace relays…",
    );
    ui.update_job(
        job_id,
        "downloading",
        "Downloading gzipped /snapshot.json from NostrFace relays…".into(),
    );

    let mut snap_urls: Vec<String> = Vec::new();
    for r in ui.current_relays() {
        if crate::relay::is_local_or_lan_ws_url(&r) {
            continue;
        }
        if let Some(http_base) = crate::relay::ws_to_http_base_url(&r) {
            snap_urls.push(format!("{http_base}/snapshot.json"));
        }
    }
    for def in crate::util::DEFAULT_CLI_RELAYS {
        if let Some(http_base) = crate::relay::ws_to_http_base_url(def) {
            let u = format!("{http_base}/snapshot.json");
            if !snap_urls.iter().any(|x| x.eq_ignore_ascii_case(&u)) {
                snap_urls.push(u);
            }
        }
    }

    let ui_bg = Arc::clone(ui);
    std::thread::spawn(move || {
        let res = (|| -> Result<(usize, usize, String), String> {
            let config = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(60)))
                .http_status_as_error(false)
                .build();
            let agent = ureq::Agent::new_with_config(config);

            let mut last_err = "No remote relay snapshot reachable".to_string();
            let mut snap_val: Option<(Value, String)> = None;
            for url in &snap_urls {
                match agent
                    .get(url)
                    .header("User-Agent", "nostrface-nf/0.8")
                    .header("Accept", "application/json")
                    .call()
                {
                    Ok(mut resp) if (200..300).contains(&resp.status().as_u16()) => {
                        match resp
                            .body_mut()
                            .with_config()
                            .limit(192 * 1024 * 1024)
                            .read_to_string()
                            .map_err(|e| e.to_string())
                            .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
                        {
                            Ok(v) => {
                                snap_val = Some((v, url.clone()));
                                break;
                            }
                            Err(e) => last_err = format!("{url}: {e}"),
                        }
                    }
                    Ok(resp) => last_err = format!("HTTP {} from {url}", resp.status().as_u16()),
                    Err(e) => last_err = format!("{url}: {e}"),
                }
            }
            let (doc, source_url) = snap_val.ok_or(last_err)?;

            let mut events: Vec<nf_core::Event> = Vec::new();
            for key in ["models", "health"] {
                if let Some(arr) = doc.get(key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Ok(ev) = serde_json::from_value::<nf_core::Event>(item.clone()) {
                            events.push(ev);
                        }
                    }
                }
            }
            ui_bg.update_job(
                job_id,
                "running",
                format!(
                    "Verifying Schnorr signatures & committing {} events to SQLite WAL…",
                    events.len()
                ),
            );
            let (inserted, _skipped) = ingester.ingest_batch(&events)?;
            let (total_ev, total_arch) = ingester.counts();
            let _ = source_url;
            Ok((inserted, total_arch.max(total_ev), format!("{total_arch} archives · {total_ev} total events")))
        })();

        syncing_flag.store(false, Ordering::Release);
        match res {
            Ok((inserted, _total, summary)) => {
                {
                    let mut guard = ui_bg.local_relay.lock().unwrap();
                    guard.last_sync_at = Some(now_unix_secs());
                    guard.last_sync_events = Some(inserted);
                    guard.last_sync_error = None;
                }
                *ui_bg.stats_cache.lock().unwrap() = None;
                ui_bg.update_job(
                    job_id,
                    "completed",
                    format!("Mirrored +{inserted} new events into local SQLite ({summary})"),
                );
            }
            Err(e) => {
                {
                    let mut guard = ui_bg.local_relay.lock().unwrap();
                    guard.last_sync_error = Some(e.clone());
                }
                ui_bg.update_job(job_id, "error", format!("Catalog mirror failed: {e}"));
            }
        }
    });

    Ok(job_id)
}

pub fn resume_persisted_services(ui: &Arc<UiState>) {
    let doc = ui.load_persisted_ui_state();
    if let Some(lr) = doc.get("localRelay").and_then(|v| v.as_object()) {
        if lr.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            let port = lr
                .get("port")
                .and_then(|v| v.as_u64())
                .filter(|&p| (1..=65535).contains(&p))
                .map(|p| p as u16)
                .unwrap_or(DEFAULT_LOCAL_RELAY_PORT);
            let lan = lr.get("lan").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Err(e) = ui.start_local_relay(port, lan) {
                eprintln!("[nf ui] warning starting persisted local relay on port {port}: {e}");
            }
        }
    }
    if doc
        .get("crossSeedActive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        start_cross_seed_bg(ui);
    }
    let published: Vec<Value> = doc
        .get("publishedModels")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if published.is_empty() {
        return;
    }
    let ui_bg = Arc::clone(ui);
    let cfg = ui.load_pledge_config();
    std::thread::spawn(move || {
        let trackers: Vec<String> = nf_core::trackers::DEFAULT_TRACKERS
            .iter()
            .map(|s| s.to_string())
            .collect();
        for item in published {
            let Some(model_id) = item.get("modelId").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(info_hash) = item.get("infoHash").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(torrent_path) = item.get("torrentPath").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(stage_dir) = item.get("stageDir").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(torrent_bytes) = std::fs::read(torrent_path) else {
                continue;
            };
            let stage = Path::new(stage_dir);
            if !stage.is_dir() {
                continue;
            }
            let job_id = ui_bg.push_job("publish", model_id, None, "Resuming BitTorrent seeder…");
            match ui_bg.shared_seed_engine(&cfg).and_then(|eng| {
                eng.start_seed_rqbit(info_hash, torrent_bytes, stage, trackers.clone())
            }) {
                Ok(handle) => {
                    ui_bg.published_seeds.lock().unwrap().push(handle);
                    ui_bg.live_seeding_swarms.fetch_add(1, Ordering::Relaxed);
                    let short_ih: String = info_hash.chars().take(12).collect();
                    ui_bg.update_job(
                        job_id,
                        "seeding",
                        format!("Seeding {model_id} ({short_ih}) · resumed"),
                    );
                }
                Err(e) => {
                    ui_bg.update_job(job_id, "error", format!("Resume seeding failed: {e}"));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_state_renders_injected_token_and_nostrface_animations() {
        let ui = UiState::new(loopback_endpoint(8765), vec![], None);
        assert_eq!(ui.token.len(), 32);
        let html = ui.render_html();
        assert!(html.contains(&ui.token));
        assert!(!html.contains("__NF_SESSION_TOKEN__"));
        assert!(html.contains("nf-shades"));
        assert!(html.contains("ow-pixel-sweep"));
        assert!(html.contains("ow-bar-wave"));
        assert!(html.contains("ow-pixel-dither"));
    }

    #[test]
    fn query_param_decodes_model_id() {
        assert_eq!(
            query_param("id=deepseek-ai%2FDeepSeek-R1&x=1", "id").as_deref(),
            Some("deepseek-ai/DeepSeek-R1")
        );
    }

    #[test]
    fn discover_ollama_models_parses_library_and_namespaced_manifests() {
        let tmp = std::env::temp_dir().join(format!("nf-ollama-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let blobs = tmp.join("blobs");
        let m1 = tmp.join("manifests/registry.ollama.ai/library/llama3.2/3b");
        let m2 = tmp.join("manifests/registry.ollama.ai/huihui_ai/qwen3-abliterated/4b-v2");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::create_dir_all(m1.parent().unwrap()).unwrap();
        std::fs::create_dir_all(m2.parent().unwrap()).unwrap();
        let manifest = r#"{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":2000000000}]}"#;
        std::fs::write(&m1, manifest).unwrap();
        std::fs::write(&m2, manifest).unwrap();
        let roots = vec![crate::cross_seed::ScanRoot {
            kind: "ollama".into(),
            dir: blobs.to_string_lossy().to_string(),
        }];
        let found = discover_ollama_models(&roots, &std::collections::HashSet::new());
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["name"], "huihui_ai/qwen3-abliterated:4b-v2");
        assert_eq!(found[1]["name"], "llama3.2:3b");
        assert_eq!(found[0]["matchedOnRelays"], false);
    }

    #[test]
    fn load_saved_relays_from_seeder_json_filters_and_deduplicates() {
        let tmp = std::env::temp_dir().join(format!("nf-relays-cfg-{}.json", std::process::id()));
        let sample = json!({"relays": ["wss://relay.nostrface.co/", "wss://RELAY.nostrface.co", "wss://custom.example.org", "https://bad"]});
        std::fs::write(&tmp, sample.to_string()).unwrap();
        let loaded = load_saved_relays_from_path(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            loaded,
            vec![
                "wss://relay.nostrface.co".to_string(),
                "wss://custom.example.org".to_string()
            ]
        );
    }

    #[test]
    fn embedded_local_relay_starts_ingests_and_short_circuits_public_relays() {
        use crate::relay::RelayTransport;
        let tmp = std::env::temp_dir().join(format!("nf-ui-local-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let ui = UiState::new(
            loopback_endpoint(18765),
            vec!["ws://127.0.0.1:1".to_string()], // dead remote stand-in if not short-circuited!
            Some(tmp.clone()),
        );
        // Bind ephemeral port 0
        let status = ui.start_local_relay_inner(0, false).unwrap();
        assert_eq!(status["running"], true);
        let local_ws = status["url"].as_str().unwrap().to_string();
        assert!(local_ws.starts_with("ws://127.0.0.1:"));
        assert_eq!(ui.current_relays()[0], local_ws);

        // Build & batch-ingest a signed kind:2003 event into the embedded SQLite relay
        let sk = nf_core::event::generate_secret_key().unwrap();
        let btih = "11223344556677889900aabbccddeeff00112233";
        let ev = nf_core::event::finalize_event(
            &nf_core::event::EventTemplate {
                kind: 2003,
                created_at: now_unix_secs() as i64,
                tags: vec![
                    vec!["d".into(), "acme/local-pack-7b".into()],
                    vec!["title".into(), "Local Pack 7B".into()],
                    vec!["x".into(), btih.into()],
                    vec![
                        "file".into(),
                        "model.safetensors".into(),
                        "4096".into(),
                        "a".repeat(64),
                    ],
                ],
                content: "offline sovereign model".into(),
            },
            &sk,
        );
        {
            let guard = ui.local_relay.lock().unwrap();
            let (ins, _) = guard.handle.as_ref().unwrap().ingest_batch(&[ev.clone()]).unwrap();
            assert_eq!(ins, 1);
        }

        let st2 = ui.local_relay_status_json();
        assert_eq!(st2["storedArchives"], 1);

        // Targeted lookup with [local_ws, unreachable wss://] MUST short-circuit on local SQLite!
        let relays = vec![local_ws.clone(), "wss://unreachable.nostrface.invalid".to_string()];
        let hits = crate::relay::PoolTransport
            .query(
                &relays,
                1500,
                &json!({"kinds": [2003], "#d": ["acme/local-pack-7b"]}),
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, ev.id);

        let stopped = ui.stop_local_relay();
        assert_eq!(stopped["running"], false);
        assert!(!ui.current_relays().contains(&local_ws));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
