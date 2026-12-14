//! Relay-pool WebSocket client. Rust parity of `packages/core/src/relay.ts`.
//!
//! Connects to N relays over `ws://`, publishes signed events (NIP-01
//! `["EVENT"]`) and runs queries (`["REQ"]`) collecting signature-verified
//! responses. Deliberately minimal — no NIP-13/WoS, no auto-reconnect; no
//! TLS (wss:// endpoints are rejected; tests use a local ws:// relay).
//!
//! The WebSocket transport is a small RFC 6455 client implemented in-crate
//! (handshake + text frames + ping/pong/close), since the offline crate
//! cache has no websocket dependency.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::event::{verify_event, Event};

#[derive(Debug)]
pub struct PublishResult {
    pub accepted: bool,
    pub accepted_by: Vec<String>,
    pub rejected_by: Vec<String>,
}

#[derive(Debug)]
pub struct RelayPoolOptions {
    /// per-relay/per-query timeout in ms (default 5000)
    pub timeout_ms: Option<u64>,
}

impl Default for RelayPoolOptions {
    fn default() -> Self {
        Self { timeout_ms: None }
    }
}

struct PendingQuery {
    events: Vec<Event>,
    seen: HashSet<String>,
    relays_seen_eose: usize,
    relay_count: usize,
    tx: Option<mpsc::Sender<Vec<Event>>>,
}

struct PublishWaiter {
    accepted: HashSet<String>,
    rejected: HashSet<String>,
    tx: Option<mpsc::Sender<PublishResult>>,
}

struct PoolState {
    /// url → socket (reader threads own message dispatch)
    sockets: HashMap<String, TcpStream>,
    queries: HashMap<String, PendingQuery>,
    publish_waiters: HashMap<String, PublishWaiter>,
}

pub struct RelayPool {
    relay_urls: Vec<String>,
    timeout_ms: u64,
    state: Arc<Mutex<PoolState>>,
}

impl RelayPool {
    pub fn new(relay_urls: Vec<String>, options: Option<RelayPoolOptions>) -> Self {
        Self {
            relay_urls,
            timeout_ms: options.and_then(|o| o.timeout_ms).unwrap_or(5000),
            state: Arc::new(Mutex::new(PoolState {
                sockets: HashMap::new(),
                queries: HashMap::new(),
                publish_waiters: HashMap::new(),
            })),
        }
    }

    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    pub fn connected_relays(&self) -> Vec<String> {
        self.state.lock().unwrap().sockets.keys().cloned().collect()
    }

    /// Connect to every configured relay. Errors if any relay fails.
    pub fn connect(&self) -> Result<(), String> {
        let mut sockets: HashMap<String, TcpStream> = HashMap::new();
        for url in &self.relay_urls {
            let stream = ws_connect(url, Duration::from_millis(self.timeout_ms))?;
            sockets.insert(url.clone(), stream);
        }
        // spawn readers, then publish the sockets
        let state = self.state.clone();
        for (url, stream) in sockets {
            let mut bg_stream = stream.try_clone().map_err(|e| format!("relay: socket clone error: {e}"))?;
            let state = state.clone();
            let url_bg = url.clone();
            std::thread::spawn(move || {
                let mut reader = WsReader::new(&mut bg_stream);
                loop {
                    match reader.read_message() {
                        Ok(Some(msg)) => {
                            if let Ok(v) = serde_json::from_str::<Value>(&msg) {
                                dispatch(&state, &url_bg, v);
                            }
                        }
                        _ => break,
                    }
                }
                state.lock().unwrap().sockets.remove(&url_bg);
            });
            self.state.lock().unwrap().sockets.insert(url, stream);
        }
        Ok(())
    }

    /// Publish a signed event; resolves once every relay answered OK
    /// (or timeout).
    pub fn publish(&self, event: &Event) -> Result<PublishResult, String> {
        let mut state = self.state.lock().unwrap();
        if state.sockets.is_empty() {
            return Ok(PublishResult { accepted: false, accepted_by: vec![], rejected_by: vec![] });
        }
        let (tx, rx) = mpsc::channel();
        state.publish_waiters.insert(
            event.id.clone(),
            PublishWaiter { accepted: HashSet::new(), rejected: HashSet::new(), tx: Some(tx) },
        );
        let payload = serde_json::to_string(&json!(["EVENT", event])).unwrap();
        for stream in state.sockets.values_mut() {
            let _ = write_text_frame(stream, &payload);
        }
        drop(state);

        match rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
            Ok(r) => Ok(r),
            Err(_) => {
                // timeout: resolve with whatever relays answered so far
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
                    Ok(PublishResult { accepted: false, accepted_by: vec![], rejected_by: vec![] })
                }
            }
        }
    }

    /// REQ a filter on every relay; returns signature-verified events.
    pub fn query(&self, filter: &Value) -> Result<Vec<Event>, String> {
        let mut state = self.state.lock().unwrap();
        if state.sockets.is_empty() {
            return Ok(vec![]);
        }
        let sub_id = format!("sub-{}", random_tag());
        let relay_count = state.sockets.len();
        let (tx, rx) = mpsc::channel();
        state.queries.insert(
            sub_id.clone(),
            PendingQuery {
                events: vec![],
                seen: HashSet::new(),
                relays_seen_eose: 0,
                relay_count,
                tx: Some(tx),
            },
        );
        let payload = serde_json::to_string(&json!(["REQ", sub_id, filter])).unwrap();
        for stream in state.sockets.values_mut() {
            let _ = write_text_frame(stream, &payload);
        }
        drop(state);

        match rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
            Ok(events) => Ok(events),
            Err(_) => {
                let mut state = self.state.lock().unwrap();
                if let Some(q) = state.queries.remove(&sub_id) {
                    Ok(q.events)
                } else {
                    Ok(vec![])
                }
            }
        }
    }

    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        for stream in state.sockets.values_mut() {
            let _ = write_close_frame(stream);
        }
        state.sockets.clear();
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
                    if q.relays_seen_eose >= q.relay_count {
                        if let Some(q) = st.queries.remove(sub) {
                            if let Some(tx) = q.tx {
                                let _ = tx.send(q.events);
                            }
                        }
                    }
                }
            }
        }
        "OK" => {
            if let (Some(id), Some(ok)) = (arr.get(1).and_then(|v| v.as_str()), arr.get(2).and_then(|v| v.as_bool())) {
                if let Some(w) = st.publish_waiters.get_mut(id) {
                    if ok {
                        w.accepted.insert(url.to_string());
                    } else {
                        w.rejected.insert(url.to_string());
                    }
                    if w.accepted.len() + w.rejected.len() >= st.sockets.len() {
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
        // NOTICE / CLOSED ignored for MVP
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 client (text frames, masked; ping→pong; close)
// ---------------------------------------------------------------------------

fn random_tag() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    format!("{:08x}{:08x}", (n >> 32) as u32 ^ 0x5bd1e995, n as u32 ^ 0x9e3779b9)
}

fn parse_ws_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("relay: only ws:// supported (got {url}); wss:// is not available in this build"))?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let path = &rest[hostport.len()..];
    let path = if path.is_empty() { "/" } else { path };
    match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| format!("relay: bad port in {url}"))?;
            Ok((h.to_string(), port, path.to_string()))
        }
        None => Ok((hostport.to_string(), 80, path.to_string())),
    }
}

fn ws_connect(url: &str, timeout: Duration) -> Result<TcpStream, String> {
    let (host, port, path) = parse_ws_url(url)?;
    let addr: SocketAddr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("relay connect error: {url}: {e}"))?
        .next()
        .ok_or_else(|| format!("relay connect error: {url}: no addresses"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("relay connect error: {url}: {e}"))?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    // handshake
    let key = base64_encode(&ws_handshake_key());
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut stream = stream;
    stream.write_all(req.as_bytes()).map_err(|e| format!("relay handshake error: {e}"))?;

    // read response headers
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 64 * 1024 {
            return Err("relay handshake: response too large".into());
        }
        stream.read(&mut byte).map_err(|e| format!("relay handshake error: {e}"))?;
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    let mut lines = head.lines();
    let status = lines.next().ok_or("relay handshake: empty response")?;
    if !status.contains("101") {
        return Err(format!("relay handshake: unexpected status \"{status}\""));
    }
    let expected = websocket_accept(&key);
    const ACCEPT_HDR: &str = "sec-websocket-accept:";
    let mut have_key = false;
    for line in lines {
        let lower = line.to_lowercase();
        if lower.starts_with(ACCEPT_HDR) {
            let v = line[ACCEPT_HDR.len()..].trim();
            if v != expected {
                return Err("relay handshake: bad Sec-WebSocket-Accept".into());
            }
            have_key = true;
        }
    }
    if !have_key {
        return Err("relay handshake: missing Sec-WebSocket-Accept".into());
    }
    stream.set_read_timeout(None).map_err(|e| e.to_string())?;
    Ok(stream)
}

fn ws_handshake_key() -> [u8; 16] {
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut key = [0u8; 16];
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    for i in 0..16 {
        key[i] = ((n >> (i % 8 * 8)) as u8).wrapping_mul(31).wrapping_add(i as u8);
    }
    key
}

/// Sec-WebSocket-Accept = base64(sha1(key + GUID))
fn websocket_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID.as_bytes());
    base64_encode(&h.finalize())
}

fn base64_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[(n >> 18) as usize & 63] as char);
        out.push(CHARS[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(CHARS[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARS[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn write_text_frame(stream: &mut TcpStream, text: &str) -> Result<(), String> {
    write_masked_frame(stream, 0x1, text.as_bytes())
}

pub fn write_close_frame(stream: &mut TcpStream) -> Result<(), String> {
    write_masked_frame(stream, 0x8, &[])
}

fn write_masked_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), String> {
    let mut frame = vec![0x80 | opcode];
    let len = payload.len();
    let mask = ws_handshake_key();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask[..4]);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).map_err(|e| format!("ws write error: {e}"))?;
    stream.flush().map_err(|e| format!("ws flush error: {e}"))?;
    Ok(())
}

struct WsReader<'a> {
    stream: &'a mut TcpStream,
}

impl<'a> WsReader<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self { stream }
    }

    /// Read one application message; replies pong to pings; returns None on
    /// EOF/close/error.
    fn read_message(&mut self) -> Result<Option<String>, String> {
        loop {
            let mut hdr = [0u8; 2];
            if self.stream.read_exact(&mut hdr).is_err() {
                return Ok(None);
            }
            let fin = hdr[0] & 0x80 != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = hdr[1] & 0x80 != 0;
            let mut len = (hdr[1] & 0x7f) as u64;
            if len == 126 {
                let mut b = [0u8; 2];
                self.stream.read_exact(&mut b).map_err(|e| e.to_string())?;
                len = u16::from_be_bytes(b) as u64;
            } else if len == 127 {
                let mut b = [0u8; 8];
                self.stream.read_exact(&mut b).map_err(|e| e.to_string())?;
                len = u64::from_be_bytes(b);
            }
            let mut mask = [0u8; 4];
            if masked {
                self.stream.read_exact(&mut mask).map_err(|e| e.to_string())?;
            }
            let mut payload = vec![0u8; len as usize];
            if len > 0 {
                self.stream.read_exact(&mut payload).map_err(|e| e.to_string())?;
            }
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match opcode {
                0x1 | 0x2 => {
                    if !fin {
                        // fragmentation not used by NIP-01; treat as one message
                        return Err("ws: fragmented frame".into());
                    }
                    return Ok(Some(String::from_utf8_lossy(&payload).into_owned()));
                }
                0x8 => return Ok(None),
                0x9 => {
                    // ping → pong
                    let _ = write_masked_frame(self.stream, 0xA, &payload);
                }
                _ => {}
            }
        }
    }
}