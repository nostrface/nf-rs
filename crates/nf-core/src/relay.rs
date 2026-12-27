//! Relay-pool WebSocket client (`ws://` and `wss://` via rustls + WebPKI roots).
//! Rust parity of `packages/core/src/relay.ts`, with bounded parallel connects
//! and post-first-EOSE grace so a slow or unreachable secondary relay never
//! stalls CLI queries.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{client_tls, Message, WebSocket};

use crate::event::{verify_event, Event};

const CONNECT_GRACE_MS: u64 = 1500;
const EOSE_GRACE_MS: u64 = 1500;

#[derive(Debug)]
pub struct PublishResult {
    pub accepted: bool,
    pub accepted_by: Vec<String>,
    pub rejected_by: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RelayPoolOptions {
    /// per-relay/per-query timeout in ms (default 5000)
    pub timeout_ms: Option<u64>,
}

struct PendingQuery {
    events: Vec<Event>,
    seen: HashSet<String>,
    relays_seen_eose: usize,
    relay_count: usize,
    /// Signals when the first relay finishes EOSE (for multi-relay grace window).
    first_eose_tx: Option<mpsc::Sender<()>>,
    /// Signals when all relays have finished EOSE.
    all_done_tx: Option<mpsc::Sender<Vec<Event>>>,
}

struct PublishWaiter {
    accepted: HashSet<String>,
    rejected: HashSet<String>,
    tx: Option<mpsc::Sender<PublishResult>>,
}

struct PoolState {
    /// url → outbound text-frame channel (dropping closes the worker)
    senders: HashMap<String, mpsc::Sender<String>>,
    queries: HashMap<String, PendingQuery>,
    publish_waiters: HashMap<String, PublishWaiter>,
}

pub struct RelayPool {
    relay_urls: Vec<String>,
    timeout_ms: u64,
    state: Arc<Mutex<PoolState>>,
}

fn parse_ws_host_port(url: &str) -> Result<(String, u16), String> {
    let (default_port, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (443u16, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (80u16, r)
    } else {
        return Err(format!("relay: unsupported scheme in {url} (expected ws:// or wss://)"));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.split('?').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return Err(format!("relay: missing host in {url}"));
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((host, tail)) = after_open.split_once(']') else {
            return Err(format!("relay: invalid IPv6 host in {url}"));
        };
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("relay: invalid port in {url}"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = host_port.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("relay: invalid port in {url}"))?;
        Ok((host.to_string(), port))
    } else {
        Ok((host_port.to_string(), default_port))
    }
}

static NOSTR_PROXY_OVERRIDE: OnceLock<RwLock<Option<String>>> = OnceLock::new();

/// Process-wide, thread-safe override for `--nostr-proxy` (avoids calling
/// `std::env::set_var` in multi-threaded processes).
pub fn set_nostr_proxy_override(proxy: Option<&str>) {
    let lock = NOSTR_PROXY_OVERRIDE.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = proxy
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
    }
}

/// Effective Nostr proxy: CLI `--nostr-proxy` override if set, otherwise `NF_NOSTR_PROXY`.
pub fn effective_nostr_proxy() -> Option<String> {
    if let Some(lock) = NOSTR_PROXY_OVERRIDE.get() {
        if let Ok(guard) = lock.read() {
            if let Some(ref p) = *guard {
                return Some(p.clone());
            }
        }
    }
    std::env::var("NF_NOSTR_PROXY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn active_relay_proxy() -> Option<String> {
    if let Some(p) = effective_nostr_proxy() {
        return Some(p);
    }
    for k in ["ALL_PROXY", "all_proxy"] {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn dial_tcp_addrs(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let mut addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("dns {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("dns {host}:{port}: no addresses"));
    }
    addrs.sort_by_key(|a| a.is_ipv6());
    let per_addr = (timeout / (addrs.len().min(3) as u32))
        .clamp(Duration::from_millis(800), Duration::from_millis(2500));
    let mut last_err = String::from("connect failed");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, per_addr) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("tcp {host}:{port}: {last_err}"))
}

fn connect_via_proxy(
    proxy_raw: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    use std::io::{Read, Write};
    let (scheme, rest) = proxy_raw
        .split_once("://")
        .ok_or_else(|| format!("invalid proxy URL: {proxy_raw}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let default_p = if scheme.starts_with("socks5") { 1080u16 } else { 8080u16 };
    let (p_host, p_port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p.parse::<u16>().map_err(|_| format!("invalid proxy port in {proxy_raw}"))?)
    } else {
        (authority, default_p)
    };

    let mut stream = dial_tcp_addrs(p_host, p_port, timeout)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    match scheme.to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" => {
            if target_host.len() > 255 {
                return Err("socks5: target hostname exceeds 255 bytes".into());
            }
            stream
                .write_all(&[0x05, 0x01, 0x00])
                .map_err(|e| format!("socks5 greeting write: {e}"))?;
            let mut greet = [0u8; 2];
            stream
                .read_exact(&mut greet)
                .map_err(|e| format!("socks5 greeting read: {e}"))?;
            if greet != [0x05, 0x00] {
                return Err(format!("socks5 greeting rejected ({greet:?})"));
            }
            let mut req = Vec::with_capacity(7 + target_host.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, target_host.len() as u8]);
            req.extend_from_slice(target_host.as_bytes());
            req.extend_from_slice(&target_port.to_be_bytes());
            stream
                .write_all(&req)
                .map_err(|e| format!("socks5 connect write: {e}"))?;
            let mut hdr = [0u8; 4];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("socks5 connect read: {e}"))?;
            if hdr[0] != 0x05 || hdr[1] != 0x00 {
                return Err(format!("socks5 connect failed (rep={})", hdr[1]));
            }
            let skip = match hdr[3] {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => {
                    let mut len_b = [0u8; 1];
                    stream.read_exact(&mut len_b).map_err(|e| format!("socks5 atyp len: {e}"))?;
                    (len_b[0] as usize) + 2
                }
                other => return Err(format!("socks5 unsupported atyp {other}")),
            };
            let mut tail = vec![0u8; skip];
            stream
                .read_exact(&mut tail)
                .map_err(|e| format!("socks5 bound addr read: {e}"))?;
            Ok(stream)
        }
        "http" => {
            let connect_req = format!(
                "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
            );
            stream
                .write_all(connect_req.as_bytes())
                .map_err(|e| format!("http proxy CONNECT write: {e}"))?;
            let mut resp = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            while !resp.ends_with(b"\r\n\r\n") {
                if resp.len() >= 8192 {
                    return Err("http proxy CONNECT header too large".into());
                }
                stream
                    .read_exact(&mut b)
                    .map_err(|e| format!("http proxy CONNECT read: {e}"))?;
                resp.push(b[0]);
            }
            let status_line = String::from_utf8_lossy(&resp);
            if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
                return Err(format!(
                    "http proxy CONNECT rejected: {}",
                    status_line.lines().next().unwrap_or("unknown")
                ));
            }
            Ok(stream)
        }
        other => Err(format!("unsupported proxy scheme \"{other}\" (expected socks5, socks5h, or http)")),
    }
}

fn connect_with_timeout(
    url: &str,
    timeout: Duration,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, String> {
    let (host, port) = parse_ws_host_port(url)?;
    let stream = if !is_loopback_host(&host) {
        if let Some(proxy_url) = active_relay_proxy() {
            connect_via_proxy(&proxy_url, &host, port, timeout)?
        } else {
            dial_tcp_addrs(&host, port, timeout)?
        }
    } else {
        dial_tcp_addrs(&host, port, timeout)?
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    client_tls(url, stream)
        .map(|(ws, _resp)| ws)
        .map_err(|e| format!("ws handshake {url}: {e}"))
}

impl RelayPool {
    pub fn new(relay_urls: Vec<String>, options: Option<RelayPoolOptions>) -> Self {
        Self {
            relay_urls,
            timeout_ms: options.and_then(|o| o.timeout_ms).unwrap_or(5000),
            state: Arc::new(Mutex::new(PoolState {
                senders: HashMap::new(),
                queries: HashMap::new(),
                publish_waiters: HashMap::new(),
            })),
        }
    }

    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    pub fn connected_relays(&self) -> Vec<String> {
        self.state.lock().unwrap().senders.keys().cloned().collect()
    }

    /// Connect to configured `ws://` or `wss://` relays in parallel with bounded
    /// per-relay timeouts. Once at least one relay connects, waits at most a
    /// short grace period (1.5s) for slower relays before returning.
    pub fn connect(&self) -> Result<(), String> {
        for url in &self.relay_urls {
            if !url.starts_with("ws://") && !url.starts_with("wss://") {
                return Err(format!(
                    "relay: unsupported scheme in {url} (expected ws:// or wss://)"
                ));
            }
        }
        if self.relay_urls.is_empty() {
            return Err("no relays configured".to_string());
        }

        let connect_timeout = Duration::from_millis(self.timeout_ms.clamp(1500, 10_000));
        let total = self.relay_urls.len();
        let (done_tx, done_rx) = mpsc::channel::<Result<(), String>>();

        for url in &self.relay_urls {
            let url_c = url.clone();
            let state = self.state.clone();
            let tx = done_tx.clone();
            std::thread::spawn(move || {
                match connect_with_timeout(&url_c, connect_timeout) {
                    Ok(mut ws) => {
                        set_short_read_timeout(ws.get_ref(), Duration::from_millis(25));
                        let (out_tx, out_rx) = mpsc::channel::<String>();
                        let url_bg = url_c.clone();
                        state.lock().unwrap().senders.insert(url_c, out_tx);
                        let _ = tx.send(Ok(()));

                        loop {
                            let mut closed_by_caller = false;
                            loop {
                                match out_rx.try_recv() {
                                    Ok(text) => {
                                        if ws.send(Message::Text(text.into())).is_err() {
                                            closed_by_caller = true;
                                            break;
                                        }
                                    }
                                    Err(mpsc::TryRecvError::Empty) => break,
                                    Err(mpsc::TryRecvError::Disconnected) => {
                                        let _ = ws.close(None);
                                        closed_by_caller = true;
                                        break;
                                    }
                                }
                            }
                            if closed_by_caller {
                                break;
                            }
                            match ws.read() {
                                Ok(Message::Text(txt)) => {
                                    if let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) {
                                        dispatch(&state, &url_bg, v);
                                    }
                                }
                                Ok(Message::Ping(p)) => {
                                    let _ = ws.send(Message::Pong(p));
                                }
                                Ok(Message::Close(_)) => break,
                                Ok(_) => {}
                                Err(tungstenite::Error::Io(ref e))
                                    if e.kind() == ErrorKind::WouldBlock
                                        || e.kind() == ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                        state.lock().unwrap().senders.remove(&url_bg);
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!("relay connect error: {url_c}: {e}")));
                    }
                }
            });
        }
        drop(done_tx);

        let hard_deadline = Instant::now() + connect_timeout + Duration::from_millis(500);
        let mut grace_deadline: Option<Instant> = None;
        let mut connected = 0usize;
        let mut finished = 0usize;
        let mut last_err: Option<String> = None;

        while finished < total {
            let target = match grace_deadline {
                Some(g) => g.min(hard_deadline),
                None => hard_deadline,
            };
            let Some(rem) = target.checked_duration_since(Instant::now()) else {
                break;
            };
            match done_rx.recv_timeout(rem) {
                Ok(Ok(())) => {
                    connected += 1;
                    finished += 1;
                    if grace_deadline.is_none() && finished < total {
                        grace_deadline =
                            Some(Instant::now() + Duration::from_millis(CONNECT_GRACE_MS));
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                    finished += 1;
                }
                Err(_) => break,
            }
        }

        if connected == 0 {
            return Err(last_err.unwrap_or_else(|| {
                format!(
                    "timed out connecting to {} relay(s) ({})",
                    total,
                    self.relay_urls.join(", ")
                )
            }));
        }
        Ok(())
    }

    /// Publish a signed event; resolves once every connected relay answered OK
    /// (or timeout).
    pub fn publish(&self, event: &Event) -> Result<PublishResult, String> {
        let mut state = self.state.lock().unwrap();
        if state.senders.is_empty() {
            return Ok(PublishResult {
                accepted: false,
                accepted_by: vec![],
                rejected_by: vec![],
            });
        }
        let (tx, rx) = mpsc::channel();
        state.publish_waiters.insert(
            event.id.clone(),
            PublishWaiter {
                accepted: HashSet::new(),
                rejected: HashSet::new(),
                tx: Some(tx),
            },
        );
        let payload = serde_json::to_string(&json!(["EVENT", event])).unwrap();
        for sender in state.senders.values() {
            let _ = sender.send(payload.clone());
        }
        drop(state);

        match rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
            Ok(r) => Ok(r),
            Err(_) => {
                let mut state = self.state.lock().unwrap();
                if let Some(w) = state.publish_waiters.remove(&event.id) {
                    let accepted_by = w.accepted.iter().cloned().collect();
                    let rejected_by = w.rejected.iter().cloned().collect();
                    Ok(PublishResult {
                        accepted: !w.accepted.is_empty(),
                        accepted_by,
                        rejected_by,
                    })
                } else {
                    Ok(PublishResult {
                        accepted: false,
                        accepted_by: vec![],
                        rejected_by: vec![],
                    })
                }
            }
        }
    }

    /// REQ a filter on every connected relay; returns signature-verified events.
    /// In multi-relay pools, once the fastest relay sends EOSE, waits at most a
    /// short grace window (1.5s) for slower relays before returning.
    pub fn query(&self, filter: &Value) -> Result<Vec<Event>, String> {
        let mut state = self.state.lock().unwrap();
        if state.senders.is_empty() {
            return Ok(vec![]);
        }
        let sub_id = format!("sub-{}", random_tag());
        let relay_count = state.senders.len();
        let (first_tx, first_rx) = mpsc::channel();
        let (all_tx, all_rx) = mpsc::channel();
        state.queries.insert(
            sub_id.clone(),
            PendingQuery {
                events: vec![],
                seen: HashSet::new(),
                relays_seen_eose: 0,
                relay_count,
                first_eose_tx: Some(first_tx),
                all_done_tx: Some(all_tx),
            },
        );
        let payload = serde_json::to_string(&json!(["REQ", sub_id, filter])).unwrap();
        for sender in state.senders.values() {
            let _ = sender.send(payload.clone());
        }
        drop(state);

        let hard_deadline = Instant::now() + Duration::from_millis(self.timeout_ms);
        let result = if relay_count <= 1 {
            match all_rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
                Ok(events) => events,
                Err(_) => self
                    .state
                    .lock()
                    .unwrap()
                    .queries
                    .remove(&sub_id)
                    .map(|q| q.events)
                    .unwrap_or_default(),
            }
        } else {
            // Wait for first relay EOSE (or hard timeout)
            let got_first = first_rx
                .recv_timeout(Duration::from_millis(self.timeout_ms))
                .is_ok();
            if got_first {
                let rem = hard_deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or(Duration::ZERO);
                let grace = rem.min(Duration::from_millis(EOSE_GRACE_MS));
                match all_rx.recv_timeout(grace) {
                    Ok(events) => events,
                    Err(_) => self
                        .state
                        .lock()
                        .unwrap()
                        .queries
                        .remove(&sub_id)
                        .map(|q| q.events)
                        .unwrap_or_default(),
                }
            } else {
                self.state
                    .lock()
                    .unwrap()
                    .queries
                    .remove(&sub_id)
                    .map(|q| q.events)
                    .unwrap_or_default()
            }
        };

        // Politely send CLOSE for the subscription
        let close_payload = serde_json::to_string(&json!(["CLOSE", sub_id])).unwrap();
        let state = self.state.lock().unwrap();
        for sender in state.senders.values() {
            let _ = sender.send(close_payload.clone());
        }
        Ok(result)
    }

    pub fn close(&self) {
        self.state.lock().unwrap().senders.clear();
    }
}

fn set_short_read_timeout(stream: &MaybeTlsStream<TcpStream>, dur: Duration) {
    match stream {
        MaybeTlsStream::Plain(s) => {
            let _ = s.set_read_timeout(Some(dur));
        }
        MaybeTlsStream::Rustls(s) => {
            let _ = s.get_ref().set_read_timeout(Some(dur));
        }
        _ => {}
    }
}

fn dispatch(state: &Arc<Mutex<PoolState>>, url: &str, msg: Value) {
    let Some(arr) = msg.as_array() else { return };
    let Some(type_) = arr.first().and_then(|v| v.as_str()) else { return };
    let mut st = state.lock().unwrap();
    match type_ {
        "EVENT" => {
            if let (Some(sub), Some(ev_val)) = (arr.get(1).and_then(|v| v.as_str()), arr.get(2)) {
                if let Ok(ev) = serde_json::from_value::<Event>(ev_val.clone()) {
                    if let Some(q) = st.queries.get_mut(sub) {
                        if !q.seen.contains(&ev.id) && verify_event(&ev) {
                            q.seen.insert(ev.id.clone());
                            q.events.push(ev);
                        }
                    }
                }
            }
        }
        "EOSE" => {
            if let Some(sub) = arr.get(1).and_then(|v| v.as_str()) {
                if let Some(q) = st.queries.get_mut(sub) {
                    q.relays_seen_eose += 1;
                    if let Some(ftx) = q.first_eose_tx.take() {
                        let _ = ftx.send(());
                    }
                    if q.relays_seen_eose >= q.relay_count {
                        if let Some(q) = st.queries.remove(sub) {
                            if let Some(tx) = q.all_done_tx {
                                let _ = tx.send(q.events);
                            }
                        }
                    }
                }
            }
        }
        "OK" => {
            if let (Some(id), Some(ok)) = (
                arr.get(1).and_then(|v| v.as_str()),
                arr.get(2).and_then(|v| v.as_bool()),
            ) {
                if let Some(w) = st.publish_waiters.get_mut(id) {
                    if ok {
                        w.accepted.insert(url.to_string());
                    } else {
                        w.rejected.insert(url.to_string());
                    }
                    if w.accepted.len() + w.rejected.len() >= st.senders.len() {
                        if let Some(w) = st.publish_waiters.remove(id) {
                            let accepted_by = w.accepted.iter().cloned().collect();
                            let rejected_by = w.rejected.iter().cloned().collect();
                            if let Some(tx) = w.tx {
                                let _ = tx.send(PublishResult {
                                    accepted: !w.accepted.is_empty(),
                                    accepted_by,
                                    rejected_by,
                                });
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn random_tag() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    format!("{:08x}{:08x}", (n >> 32) as u32 ^ 0x5bd1e995, n as u32 ^ 0x9e3779b9)
}
