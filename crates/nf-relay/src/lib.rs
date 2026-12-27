//! `nf-relay` library interface (`start_relay`, `RelayConfig`, `RelayHandle`).

pub mod policy;
pub mod server;
pub mod sidecars;
pub mod store;
pub mod views;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot, Semaphore};

use crate::policy::is_hex_len;
use crate::server::{build_router, AppState, BroadcastEvent, MAX_GLOBAL_INFLIGHT_REQS};
use crate::sidecars::{HfMetricsReader, LineageReader};
use crate::store::RelayStore;
use crate::views::ViewsCache;

#[derive(Debug, Clone, Default)]
pub struct RelayConfig {
    pub host: String,
    pub port: u16,
    pub data_path: Option<PathBuf>,
    pub lineage_path: Option<PathBuf>,
    pub hf_metrics_path: Option<PathBuf>,
    pub trusted_scrapers: HashSet<String>,
    pub chat_limit: Option<usize>,
}

#[derive(Clone)]
pub struct RelayIngester {
    state: Arc<AppState>,
}

impl RelayIngester {
    pub fn counts(&self) -> (usize, usize) {
        self.state.store.counts()
    }

    pub fn ingest_batch(&self, events: &[nf_core::Event]) -> Result<(usize, usize), String> {
        let (inserted, skipped) = self.state.store.ingest_batch(events)?;
        if inserted > 0 {
            self.state.views.mark_dirty();
        }
        Ok((inserted, skipped))
    }
}

pub struct RelayHandle {
    pub port: u16,
    pub url: String,
    pub db_path: Option<PathBuf>,
    state: Arc<AppState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RelayHandle {
    pub fn ingester(&self) -> RelayIngester {
        RelayIngester {
            state: self.state.clone(),
        }
    }

    /// Return `(total_events, kind_2003_archives)` stored in this relay's SQLite DB.
    pub fn counts(&self) -> (usize, usize) {
        self.state.store.counts()
    }

    /// Bulk-verify and ingest a batch of events in a single SQLite transaction,
    /// marking SWR HTTP views dirty when any accepted event affects catalog/stats.
    pub fn ingest_batch(&self, events: &[nf_core::Event]) -> Result<(usize, usize), String> {
        let (inserted, skipped) = self.state.store.ingest_batch(events)?;
        if inserted > 0 {
            self.state.views.mark_dirty();
        }
        Ok((inserted, skipped))
    }

    pub async fn close(mut self) {
        self.state
            .shutting_down
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut jh) = self.join_handle.take() {
            // Bound WebSocket drain wait to 1s so persistent Nostr clients never block SIGTERM
            if tokio::time::timeout(std::time::Duration::from_secs(1), &mut jh)
                .await
                .is_err()
            {
                jh.abort();
                let _ = jh.await;
            }
        }
        let bg: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = self.state.bg_tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for h in &bg {
            h.abort();
        }
        for mut h in bg {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), &mut h).await;
        }
    }
}

pub fn parse_trusted_scrapers_env() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(raw) = std::env::var("NF_TRUSTED_SCRAPERS") {
        for part in raw.split(',') {
            let pk = part.trim().to_ascii_lowercase();
            if is_hex_len(&pk, 64) {
                set.insert(pk);
            }
        }
    }
    set
}

pub async fn start_relay(cfg: RelayConfig) -> Result<RelayHandle, String> {
    let host = if cfg.host.trim().is_empty() {
        "0.0.0.0".to_string()
    } else {
        cfg.host.clone()
    };

    let data_dir = cfg
        .data_path
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let resolved_lineage = cfg
        .lineage_path
        .clone()
        .or_else(|| {
            std::env::var("NF_OAP_LINEAGE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| data_dir.as_ref().map(|d| d.join("oap-bitcoin").join("lineage-state.json")));

    let resolved_hf = cfg
        .hf_metrics_path
        .clone()
        .or_else(|| {
            std::env::var("NF_HF_METRICS_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| data_dir.as_ref().map(|d| d.join("hf-metrics.json")));

    let mut trusted = parse_trusted_scrapers_env();
    for pk in &cfg.trusted_scrapers {
        let lower = pk.trim().to_ascii_lowercase();
        if is_hex_len(&lower, 64) {
            trusted.insert(lower);
        }
    }

    let data_path_clone = cfg.data_path.clone();
    let chat_limit = cfg.chat_limit;
    let store = tokio::task::spawn_blocking(move || {
        RelayStore::open(data_path_clone.as_deref(), chat_limit)
    })
    .await
    .map_err(|e| format!("store init task failed: {e}"))??;

    let db_path = store.db_path().map(|p| p.to_path_buf());
    let (broadcast_tx, _) = broadcast::channel::<BroadcastEvent>(2048);

    let state = Arc::new(AppState {
        store,
        views: ViewsCache::new(trusted.clone()),
        lineage: LineageReader::new(resolved_lineage),
        hf_metrics: HfMetricsReader::new(resolved_hf),
        trusted_scrapers: trusted,
        broadcast_tx,
        conns_by_ip: Mutex::new(HashMap::new()),
        req_sem: Arc::new(Semaphore::new(MAX_GLOBAL_INFLIGHT_REQS)),
        shutting_down: std::sync::atomic::AtomicBool::new(false),
        bg_tasks: Mutex::new(Vec::new()),
    });

    // Pre-warm HTTP views once at boot so the very first `/catalog-index.json` request responds in <1ms
    {
        let st = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = st.views.warm_sync(&st.store, &st.hf_metrics);
        })
        .await;
    }

    let bind_str = format!("{host}:{}", cfg.port);
    let listener = TcpListener::bind(&bind_str)
        .await
        .map_err(|e| format!("bind {bind_str}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    let bound_port = local_addr.port();

    let state_for_handle = state.clone();
    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let join_handle = tokio::spawn(async move {
        let svc = app.into_make_service_with_connect_info::<SocketAddr>();
        let server = axum::serve(listener, svc).with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        });
        if let Err(e) = server.await {
            eprintln!("[nf-relay] server error: {e}");
        }
    });

    let url_host = if host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        host.as_str()
    };

    Ok(RelayHandle {
        port: bound_port,
        url: format!("ws://{url_host}:{bound_port}"),
        db_path,
        state: state_for_handle,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}
