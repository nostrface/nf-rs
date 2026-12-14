//! Relay-pool WebSocket client (`ws://` and `wss://` via rustls + WebPKI roots).
//! Rust parity of `packages/core/src/relay.ts`.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message};

use crate::event::{verify_event, Event};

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
    tx: Option<mpsc::Sender<Vec<Event>>>,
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

    /// Connect to configured `ws://` or `wss://` relays. Succeeds if at least
    /// one relay connects (tolerating partial relay outages); errors if none
    /// connect or if any URL has a non-ws(s) scheme.
    pub fn connect(&self) -> Result<(), String> {
        for url in &self.relay_urls {
            if !url.starts_with("ws://") && !url.starts_with("wss://") {
                return Err(format!("relay: unsupported scheme in {url} (expected ws:// or wss://)"));
            }
        }
        let mut last_err = String::from("no relays configured");
        let mut connected = 0usize;

        for url in &self.relay_urls {
            match connect(url.as_str()) {
                Ok((mut ws, _resp)) => {
                    set_short_read_timeout(ws.get_ref(), Duration::from_millis(25));
                    let (out_tx, out_rx) = mpsc::channel::<String>();
                    let state = self.state.clone();
                    let url_bg = url.clone();

                    self.state.lock().unwrap().senders.insert(url.clone(), out_tx);
                    connected += 1;

                    std::thread::spawn(move || {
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
                    });
                }
                Err(e) => {
                    last_err = format!("relay connect error: {url}: {e}");
                }
            }
        }

        if connected == 0 {
            return Err(last_err);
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
    pub fn query(&self, filter: &Value) -> Result<Vec<Event>, String> {
        let mut state = self.state.lock().unwrap();
        if state.senders.is_empty() {
            return Ok(vec![]);
        }
        let sub_id = format!("sub-{}", random_tag());
        let relay_count = state.senders.len();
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
        for sender in state.senders.values() {
            let _ = sender.send(payload.clone());
        }
        drop(state);

        let result = match rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
            Ok(events) => events,
            Err(_) => {
                let mut state = self.state.lock().unwrap();
                if let Some(q) = state.queries.remove(&sub_id) {
                    q.events
                } else {
                    vec![]
                }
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
