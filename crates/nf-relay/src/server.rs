//! Axum HTTP + NIP-01 WebSocket server with CORS, gzip negotiation, NIP-11,
//! live event broadcast fanout, and per-IP connection/message rate limits.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use nf_core::{is_valid_oap_content_id, Event};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, Semaphore};

use crate::policy::{
    matches_filter, validate_req_filter, MAX_FILTERS_PER_REQ, MAX_PAYLOAD_BYTES, MAX_SUBS_PER_CONN,
};
use crate::sidecars::{HfMetricsReader, LineageReader};
use crate::store::{IngestOutcome, RelayStore};
use crate::views::{BuiltViews, EncodedJsonView, ViewsCache};

const MAX_CONNS_PER_REMOTE_IP: usize = 64;
const MAX_MSGS_PER_10S_WINDOW: usize = 300;
const RATE_WINDOW: Duration = Duration::from_secs(10);
pub const MAX_CONCURRENT_REQS_PER_CONN: usize = 4;
pub const MAX_GLOBAL_INFLIGHT_REQS: usize = 32;

type InflightReqMap = Arc<Mutex<HashMap<String, (u64, tokio::task::AbortHandle)>>>;

#[derive(Clone)]
pub struct BroadcastEvent {
    pub event: Arc<Event>,
    pub raw_json: Arc<String>,
}

pub struct AppState {
    pub store: RelayStore,
    pub views: ViewsCache,
    pub lineage: LineageReader,
    pub hf_metrics: HfMetricsReader,
    pub trusted_scrapers: HashSet<String>,
    pub broadcast_tx: broadcast::Sender<BroadcastEvent>,
    pub conns_by_ip: Mutex<HashMap<String, usize>>,
    pub req_sem: Arc<Semaphore>,
    pub shutting_down: std::sync::atomic::AtomicBool,
    pub bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl AppState {
    pub fn track_bg_task(&self, handle: tokio::task::JoinHandle<()>) {
        if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
            handle.abort();
            return;
        }
        let mut guard = self.bg_tasks.lock().unwrap();
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/snapshot.json", any(handle_snapshot))
        .route("/stats.json", any(handle_stats))
        .route("/catalog-index.json", any(handle_catalog_index))
        .route("/patches.json", any(handle_patches))
        .route("/oap-lineage.json", any(handle_lineage))
        .route("/hf-metrics.json", any(handle_hf_metrics))
        .route("/model/:file", any(handle_model_file))
        .route("/", any(handle_root))
        .fallback(any(handle_fallback))
        .with_state(state)
}

fn cors_headers(res: &mut Response) {
    let h = res.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static("Accept, Content-Type"),
    );
}

fn options_response() -> Response {
    let mut res = StatusCode::NO_CONTENT.into_response();
    cors_headers(&mut res);
    res
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(',')
                .any(|part| part.trim().split(';').next().map(|t| t.trim().eq_ignore_ascii_case("gzip")).unwrap_or(false))
        })
        .unwrap_or(false)
}

fn get_views_swr(state: &Arc<AppState>) -> Arc<BuiltViews> {
    if state.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
        return state.views.get_swr(|_| {}, &state.hf_metrics);
    }
    let st_outer = state.clone();
    let st = state.clone();
    state.views.get_swr(
        move |mut delay| {
            let jh = tokio::spawn(async move {
                loop {
                    if st.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if st.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let st_iter = st.clone();
                    let needs_followup = tokio::task::spawn_blocking(move || {
                        if st_iter.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                            return false;
                        }
                        st_iter
                            .views
                            .run_background_revalidate(&st_iter.store, &st_iter.hf_metrics)
                    })
                    .await
                    .unwrap_or(false);
                    if !needs_followup {
                        break;
                    }
                    delay = Duration::from_millis(1500);
                }
            });
            st_outer.track_bg_task(jh);
        },
        &state.hf_metrics,
    )
}

async fn json_view_response(
    headers: &HeaderMap,
    view: Arc<EncodedJsonView>,
    cache_control: &'static str,
) -> Response {
    let use_gzip = accepts_gzip(headers);
    let body_bytes = if use_gzip {
        view.gzip.as_ref().clone()
    } else if view.has_plain() {
        view.plain_bytes()
    } else {
        let v_clone = view.clone();
        tokio::task::spawn_blocking(move || v_clone.plain_bytes())
            .await
            .unwrap_or_default()
    };
    let mut res = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::VARY, "Accept-Encoding")
        .header(header::CACHE_CONTROL, cache_control);
    if use_gzip {
        res = res.header(header::CONTENT_ENCODING, "gzip");
    }
    let mut out = res
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    cors_headers(&mut out);
    out
}

fn plain_json_response(status: StatusCode, body: String, cache_control: Option<&'static str>) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
    if let Some(cc) = cache_control {
        builder = builder.header(header::CACHE_CONTROL, cc);
    }
    let mut out = builder
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    cors_headers(&mut out);
    out
}

async fn handle_snapshot(
    method: Method,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let snap = state.views.get_snapshot_async(state.clone()).await;
    json_view_response(&headers, snap, "public, max-age=120").await
}

async fn handle_stats(
    method: Method,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let v = get_views_swr(&state);
    json_view_response(&headers, Arc::new(v.stats.clone()), "public, max-age=120").await
}

async fn handle_catalog_index(
    method: Method,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let v = get_views_swr(&state);
    json_view_response(&headers, Arc::new(v.catalog_index.clone()), "public, max-age=120").await
}

async fn handle_patches(
    method: Method,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let v = get_views_swr(&state);
    json_view_response(&headers, Arc::new(v.patches.clone()), "public, max-age=120").await
}

async fn handle_lineage(method: Method, State(state): State<Arc<AppState>>) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let body = tokio::task::spawn_blocking(move || state.lineage.read_json())
        .await
        .unwrap_or_else(|_| crate::sidecars::pre_genesis_lineage_json());
    plain_json_response(StatusCode::OK, body, Some("public, max-age=60"))
}

async fn handle_hf_metrics(method: Method, State(state): State<Arc<AppState>>) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let body = tokio::task::spawn_blocking(move || state.hf_metrics.read().raw_json)
        .await
        .unwrap_or_else(|_| r#"{"updatedAt":0,"metrics":{}}"#.into());
    plain_json_response(StatusCode::OK, body, Some("public, max-age=300"))
}

async fn handle_model_file(
    method: Method,
    AxumPath(file): AxumPath<String>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(raw_hash) = file.strip_suffix(".json") else {
        return upgrade_required_response();
    };
    let hash = raw_hash.to_ascii_lowercase();
    let valid_key = ((40..=64).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        || is_valid_oap_content_id(&hash);
    if !valid_key {
        return upgrade_required_response();
    }

    let views = get_views_swr(&state);
    let Some(meta) = views.model_lookup.get(&hash).cloned() else {
        return plain_json_response(
            StatusCode::NOT_FOUND,
            r#"{"error":"not_found"}"#.to_string(),
            None,
        );
    };

    let st = state.clone();
    let body_opt = tokio::task::spawn_blocking(move || -> Option<String> {
        let model_raw = st.store.get_event_raw_by_id(&meta.model_event_id)?;
        let model_val: Value = serde_json::from_str(&model_raw).unwrap_or(Value::Null);

        let health_val: Value = views
            .health_event_id_by_hash
            .get(&meta.x_tag)
            .and_then(|hid| st.store.get_event_raw_by_id(hid))
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);

        let likes = views.likes_by_hash.get(&meta.x_tag).copied().unwrap_or(0);
        let hf_likes = views.hf_likes_by_hash.get(&meta.x_tag).copied().unwrap_or(0);
        let trending = views
            .trending_by_hash
            .get(&meta.x_tag)
            .copied()
            .unwrap_or(0.0);
        let trending_val: Value = if trending.fract() == 0.0 {
            json!(trending as i64)
        } else {
            json!(trending)
        };

        let mut seen_patch_ids = HashSet::new();
        let mut patches: Vec<Value> = Vec::new();
        if let Some(ids) = views.patch_ids_by_hash.get(&meta.x_tag) {
            for pid in ids {
                if seen_patch_ids.insert(pid.clone()) {
                    if let Some(raw) = st.store.get_event_raw_by_id(pid) {
                        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                            patches.push(v);
                        }
                    }
                }
            }
        }
        if !meta.d_tag_lower.is_empty() {
            if let Some(ids) = views.patch_ids_by_base.get(&meta.d_tag_lower) {
                for pid in ids {
                    if seen_patch_ids.insert(pid.clone()) {
                        if let Some(raw) = st.store.get_event_raw_by_id(pid) {
                            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                                patches.push(v);
                            }
                        }
                    }
                }
            }
        }

        Some(
            serde_json::to_string(&json!({
                "model": model_val,
                "health": health_val,
                "likes": likes,
                "hfLikes": hf_likes,
                "trendingScore": trending_val,
                "patches": patches,
            }))
            .unwrap_or_else(|_| r#"{"error":"internal"}"#.into()),
        )
    })
    .await
    .ok()
    .flatten();

    let Some(body) = body_opt else {
        return plain_json_response(
            StatusCode::NOT_FOUND,
            r#"{"error":"not_found"}"#.to_string(),
            None,
        );
    };

    plain_json_response(StatusCode::OK, body, Some("public, max-age=120"))
}

fn upgrade_required_response() -> Response {
    let mut out = Response::builder()
        .status(StatusCode::UPGRADE_REQUIRED)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Upgrade Required"))
        .unwrap_or_else(|_| StatusCode::UPGRADE_REQUIRED.into_response());
    cors_headers(&mut out);
    out
}

async fn handle_fallback(method: Method, headers: HeaderMap) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if method == Method::GET && is_nip11_request(&headers) {
        return nip11_response();
    }
    upgrade_required_response()
}

fn is_nip11_request(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("application/nostr+json"))
        .unwrap_or(false)
}

fn nip11_response() -> Response {
    let body = serde_json::to_string(&json!({
        "name": "NostrFace Relay",
        "description": "Uncensorable open-weight AI model & dataset relay (NIP-35 kind 2003 + swarm telemetry)",
        "supported_nips": [1, 9, 11, 25, 28, 35, 56],
        "software": "https://github.com/nostrface/nf-rs",
        "version": env!("CARGO_PKG_VERSION"),
    }))
    .unwrap();
    let mut out = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/nostr+json; charset=utf-8")
        .body(Body::from(body))
        .unwrap();
    cors_headers(&mut out);
    out
}

fn normalize_forwarded_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Some(addr.to_string());
    }
    Some(trimmed.to_string())
}

/// Extract client IP for per-IP connection and message rate limiting.
/// When the TCP peer is loopback (`127.0.0.1` / `::1`) and a reverse proxy
/// header (`CF-Connecting-IP`, `X-Real-IP`, or first IP in `X-Forwarded-For`)
/// is present, enforce limits against that forwarded client IP. Bare loopback
/// connections without proxy headers remain uncapped for local tests/sync.
pub fn extract_rate_limit_ip(peer_addr: SocketAddr, headers: &HeaderMap) -> Option<String> {
    let ip = peer_addr.ip();
    if ip.is_loopback() {
        for hdr in ["cf-connecting-ip", "x-real-ip"] {
            if let Some(val) = headers
                .get(hdr)
                .and_then(|v| v.to_str().ok())
                .and_then(normalize_forwarded_ip)
            {
                return Some(val);
            }
        }
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(normalize_forwarded_ip)
        {
            return Some(xff);
        }
        None
    } else {
        Some(ip.to_string())
    }
}

async fn handle_root(
    method: Method,
    headers: HeaderMap,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    ws: Option<WebSocketUpgrade>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if method == Method::OPTIONS {
        return options_response();
    }
    if let Some(ws_upgrade) = ws {
        let rate_ip = extract_rate_limit_ip(peer_addr, &headers);
        if let Some(ref ip_key) = rate_ip {
            let mut map = state.conns_by_ip.lock().unwrap();
            let cur = map.get(ip_key).copied().unwrap_or(0);
            if cur >= MAX_CONNS_PER_REMOTE_IP {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate-limited: too many concurrent connections",
                )
                    .into_response();
            }
            map.insert(ip_key.clone(), cur + 1);
        }
        let st = state.clone();
        return ws_upgrade
            .max_message_size(MAX_PAYLOAD_BYTES)
            .max_frame_size(MAX_PAYLOAD_BYTES)
            .on_upgrade(move |socket| run_ws_connection(socket, st, rate_ip));
    }
    if method == Method::GET && is_nip11_request(&headers) {
        return nip11_response();
    }
    upgrade_required_response()
}

struct IpConnGuard {
    state: Arc<AppState>,
    ip: Option<String>,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        if let Some(ref ip_key) = self.ip {
            let mut map = self.state.conns_by_ip.lock().unwrap();
            if let Some(cur) = map.get_mut(ip_key) {
                if *cur <= 1 {
                    map.remove(ip_key);
                } else {
                    *cur -= 1;
                }
            }
        }
    }
}

struct InflightReqGuard {
    inflight: InflightReqMap,
}

impl Drop for InflightReqGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inflight.lock() {
            for (_, (_, handle)) in guard.drain() {
                handle.abort();
            }
        }
    }
}

async fn run_ws_connection(socket: WebSocket, state: Arc<AppState>, rate_ip: Option<String>) {
    let _ip_guard = IpConnGuard {
        state: state.clone(),
        ip: rate_ip.clone(),
    };

    let (out_tx, mut out_rx) = mpsc::channel::<String>(512);
    let mut bcast_rx = state.broadcast_tx.subscribe();
    let subs: Arc<Mutex<HashMap<String, Vec<serde_json::Map<String, Value>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let inflight_reqs: InflightReqMap = Arc::new(Mutex::new(HashMap::new()));
    let _inflight_guard = InflightReqGuard {
        inflight: inflight_reqs.clone(),
    };
    let conn_req_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQS_PER_CONN));
    let req_gen = AtomicU64::new(0);

    let mut socket = socket;
    let mut window_start = Instant::now();
    let mut window_msgs = 0usize;

    loop {
        tokio::select! {
            biased;

            Some(outbound) = out_rx.recv() => {
                if socket.send(Message::Text(outbound)).await.is_err() {
                    break;
                }
            }

            bcast = bcast_rx.recv() => {
                match bcast {
                    Ok(item) => {
                        let matching_subs: Vec<String> = {
                            let guard = subs.lock().unwrap();
                            guard
                                .iter()
                                .filter(|(_sid, filters)| {
                                    filters.iter().any(|f| matches_filter(&item.event, f))
                                })
                                .map(|(sid, _)| sid.clone())
                                .collect()
                        };
                        for sid in matching_subs {
                            let sid_json = serde_json::to_string(&sid).unwrap_or_else(|_| "\"\"".into());
                            let frame = format!("[\"EVENT\",{sid_json},{}]", item.raw_json);
                            if socket.send(Message::Text(frame)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }

            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        if rate_ip.is_some() {
                            if window_start.elapsed() >= RATE_WINDOW {
                                window_start = Instant::now();
                                window_msgs = 0;
                            }
                            window_msgs += 1;
                            if window_msgs > MAX_MSGS_PER_10S_WINDOW {
                                let _ = socket
                                    .send(Message::Text(
                                        r#"["NOTICE","rate-limited: too many messages"]"#.into(),
                                    ))
                                    .await;
                                continue;
                            }
                        }
                        handle_nip01_text(
                            &text,
                            &state,
                            &subs,
                            &inflight_reqs,
                            &conn_req_sem,
                            &req_gen,
                            &out_tx,
                        )
                        .await;
                    }
                    Message::Ping(p) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }
}

async fn handle_nip01_text(
    text: &str,
    state: &Arc<AppState>,
    subs: &Arc<Mutex<HashMap<String, Vec<serde_json::Map<String, Value>>>>>,
    inflight_reqs: &InflightReqMap,
    conn_req_sem: &Arc<Semaphore>,
    req_gen: &AtomicU64,
    out_tx: &mpsc::Sender<String>,
) {
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        let _ = out_tx
            .send(r#"["NOTICE","invalid: malformed JSON"]"#.into())
            .await;
        return;
    };
    let Some(arr) = parsed.as_array() else {
        let _ = out_tx
            .send(r#"["NOTICE","invalid: expected JSON array"]"#.into())
            .await;
        return;
    };
    let Some(verb) = arr.first().and_then(|v| v.as_str()) else {
        return;
    };

    match verb {
        "EVENT" => {
            let Some(ev_val) = arr.get(1) else {
                let _ = out_tx
                    .send(r#"["NOTICE","invalid: missing event object"]"#.into())
                    .await;
                return;
            };
            let ev_id = ev_val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let Ok(event) = serde_json::from_value::<Event>(ev_val.clone()) else {
                let ok_msg = serde_json::to_string(&json!([
                    "OK",
                    ev_id,
                    false,
                    "invalid: malformed event"
                ]))
                .unwrap();
                let _ = out_tx.send(ok_msg).await;
                return;
            };
            let raw_json = serde_json::to_string(ev_val).unwrap_or_default();
            let st = state.clone();
            let ev_clone = event.clone();
            let raw_clone = raw_json.clone();
            let outcome = tokio::task::spawn_blocking(move || st.store.ingest(&ev_clone, &raw_clone))
                .await
                .unwrap_or_else(|_| IngestOutcome::Rejected("error: internal task error".into()));

            match outcome {
                IngestOutcome::Stored { affects_views } => {
                    if affects_views {
                        state.views.mark_dirty();
                        // Proactively kick off coalesced background SWR revalidation on ingest
                        let _ = get_views_swr(&state);
                    }
                    let ok_msg =
                        serde_json::to_string(&json!(["OK", event.id, true, ""])).unwrap();
                    let _ = out_tx.send(ok_msg).await;
                    let _ = state.broadcast_tx.send(BroadcastEvent {
                        event: Arc::new(event),
                        raw_json: Arc::new(raw_json),
                    });
                }
                IngestOutcome::Duplicate => {
                    let ok_msg = serde_json::to_string(&json!([
                        "OK",
                        event.id,
                        true,
                        "duplicate: already stored"
                    ]))
                    .unwrap();
                    let _ = out_tx.send(ok_msg).await;
                }
                IngestOutcome::Ephemeral => {
                    let ok_msg =
                        serde_json::to_string(&json!(["OK", event.id, true, ""])).unwrap();
                    let _ = out_tx.send(ok_msg).await;
                    let _ = state.broadcast_tx.send(BroadcastEvent {
                        event: Arc::new(event),
                        raw_json: Arc::new(raw_json),
                    });
                }
                IngestOutcome::Rejected(reason) => {
                    let ok_msg =
                        serde_json::to_string(&json!(["OK", event.id, false, reason])).unwrap();
                    let _ = out_tx.send(ok_msg).await;
                }
            }
        }
        "REQ" => {
            let Some(sub_id) = arr.get(1).and_then(|v| v.as_str()) else {
                let _ = out_tx
                    .send(r#"["NOTICE","invalid: REQ missing subscription id"]"#.into())
                    .await;
                return;
            };
            if sub_id.is_empty() || sub_id.len() > 128 {
                let _ = out_tx
                    .send(r#"["NOTICE","invalid: subscription id length"]"#.into())
                    .await;
                return;
            }
            let filter_vals = &arr[2..];
            if filter_vals.is_empty() || filter_vals.len() > MAX_FILTERS_PER_REQ {
                let _ = out_tx
                    .send(r#"["NOTICE","invalid: too many or zero REQ filters"]"#.into())
                    .await;
                return;
            }
            let mut filters = Vec::with_capacity(filter_vals.len());
            for fv in filter_vals {
                let Some(obj) = fv.as_object() else {
                    let _ = out_tx
                        .send(r#"["NOTICE","invalid: filter must be an object"]"#.into())
                        .await;
                    return;
                };
                if let Err(reason) = validate_req_filter(obj) {
                    let msg = serde_json::to_string(&json!(["NOTICE", reason])).unwrap();
                    let _ = out_tx.send(msg).await;
                    return;
                }
                filters.push(obj.clone());
            }

            let over_cap = {
                let mut guard = subs.lock().unwrap();
                if !guard.contains_key(sub_id) && guard.len() >= MAX_SUBS_PER_CONN {
                    true
                } else {
                    guard.insert(sub_id.to_string(), filters.clone());
                    false
                }
            };
            if over_cap {
                let _ = out_tx
                    .send(
                        r#"["NOTICE","rate-limited: too many subscriptions on connection"]"#.into(),
                    )
                    .await;
                return;
            }

            // Enforce per-connection and global concurrency limits BEFORE aborting any
            // previous in-flight REQ for `sub_id`, so a rate-limited REQ never cancels an
            // already-accepted query before it can emit EOSE.
            let Ok(conn_permit) = conn_req_sem.clone().try_acquire_owned() else {
                let _ = out_tx
                    .send(r#"["NOTICE","rate-limited: too many concurrent queries"]"#.into())
                    .await;
                return;
            };
            let Ok(global_permit) = state.req_sem.clone().try_acquire_owned() else {
                let _ = out_tx
                    .send(r#"["NOTICE","rate-limited: too many concurrent queries"]"#.into())
                    .await;
                return;
            };

            // Abort any previous in-flight REQ query for this same `sub_id` now that the
            // replacement query has been admitted.
            if let Some((_, prev_handle)) = inflight_reqs.lock().unwrap().remove(sub_id) {
                prev_handle.abort();
            }

            let gen_id = req_gen.fetch_add(1, Ordering::Relaxed) + 1;
            let st = state.clone();
            let sub_id_owned = sub_id.to_string();
            let sub_id_cleanup = sub_id_owned.clone();
            let inflight_cleanup = inflight_reqs.clone();
            let tx = out_tx.clone();
            let jh = tokio::spawn(async move {
                struct Cleanup {
                    map: InflightReqMap,
                    sub_id: String,
                    gen_id: u64,
                }
                impl Drop for Cleanup {
                    fn drop(&mut self) {
                        if let Ok(mut guard) = self.map.lock() {
                            if guard.get(&self.sub_id).map(|(g, _)| *g) == Some(self.gen_id) {
                                guard.remove(&self.sub_id);
                            }
                        }
                    }
                }
                let _cleanup = Cleanup {
                    map: inflight_cleanup,
                    sub_id: sub_id_cleanup,
                    gen_id,
                };

                if st.shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let st_q = st.clone();
                // Hold both semaphore permits inside `spawn_blocking` so global & per-connection
                // SQLite blocking query concurrency remains strictly bounded even if this task is aborted.
                let matched = tokio::task::spawn_blocking(move || {
                    let _conn_p = conn_permit;
                    let _global_p = global_permit;
                    st_q.store.query_req_filters(&filters, &st_q.trusted_scrapers)
                })
                .await
                .unwrap_or_default();

                let sid_json =
                    serde_json::to_string(&sub_id_owned).unwrap_or_else(|_| "\"\"".into());
                for raw_ev in matched {
                    let frame = format!("[\"EVENT\",{sid_json},{raw_ev}]");
                    if tx.send(frame).await.is_err() {
                        return;
                    }
                }
                let _ = tx.send(format!("[\"EOSE\",{sid_json}]")).await;
            });
            inflight_reqs
                .lock()
                .unwrap()
                .insert(sub_id.to_string(), (gen_id, jh.abort_handle()));
            state.track_bg_task(jh);
        }
        "CLOSE" => {
            if let Some(sub_id) = arr.get(1).and_then(|v| v.as_str()) {
                subs.lock().unwrap().remove(sub_id);
                if let Some((_, prev_handle)) = inflight_reqs.lock().unwrap().remove(sub_id) {
                    prev_handle.abort();
                }
            }
        }
        _ => {}
    }
}
