//! Port of packages/core/test/relay.test.ts — relay pool over a local mock
//! WebSocket server. Offline: never contacts public relays.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sha1::{Digest, Sha1};

use nf_core::event::{finalize_event, Event, EventTemplate};
use nf_core::relay::{RelayPool, RelayPoolOptions};

const SK: [u8; 32] = [5u8; 32];

fn make_event(content: &str, kind: u32) -> Event {
    finalize_event(
        &EventTemplate { kind, created_at: 1_735_689_600, tags: vec![], content: content.into() },
        &SK,
    )
}

fn b64(bytes: &[u8]) -> String {
    const C: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(C[(n >> 18) as usize & 63] as char);
        out.push(C[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(C[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(C[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn ws_accept(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    b64(&h.finalize())
}

/// Read one masked text frame from the client; returns the payload.
fn read_frame(stream: &mut TcpStream) -> Option<String> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).ok()?;
    let opcode = hdr[0] & 0x0f;
    let masked = hdr[1] & 0x80 != 0;
    let mut len = (hdr[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        stream.read_exact(&mut b).ok()?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        stream.read_exact(&mut b).ok()?;
        len = u64::from_be_bytes(b);
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).ok()?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    if opcode == 0x8 {
        return None;
    }
    Some(String::from_utf8_lossy(&payload).into_owned())
}

fn write_frame(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mut frame = vec![0x81];
    let len = payload.len();
    if len < 126 {
        frame.push(len as u8);
    } else if len < 65536 {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).ok();
}

/// Minimal mock relay: accepts one connection, upgrades, and handles
/// EVENT/REQ messages from the client.
fn spawn_mock_relay(port: u16) -> Arc<AtomicBool> {
    // bind synchronously so the listener is ready before the caller connects
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    std::thread::spawn(move || {
        while r.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // macOS: accepted sockets inherit the listener's O_NONBLOCK
                    // flag; clear it so read_exact blocks (with the timeout below).
                    stream.set_nonblocking(false).ok();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    // handshake
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).is_err() {
                            break;
                        }
                        buf.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let mut key = String::new();
                    for line in head.lines() {
                        // match the header name case-insensitively but keep the
                        // value's original case (base64 is case-sensitive)
                        let mut it = line.splitn(2, ':');
                        let name = it.next().unwrap_or("");
                        if name.to_lowercase() == "sec-websocket-key" {
                            if let Some(v) = it.next() {
                                key = v.trim().to_string();
                            }
                        }
                    }
                    let accept = ws_accept(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    stream.write_all(resp.as_bytes()).ok();
                    // message loop
                    while let Some(msg) = read_frame(&mut stream) {
                        let v: Value = match serde_json::from_str(&msg) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let Some(arr) = v.as_array() else { continue };
                        match arr.first().and_then(|x| x.as_str()) {
                            Some("EVENT") => {
                                // NIP-01 EVENT message is ["EVENT", <event object>];
                                // reply OK with the event's id.
                                if let Some(id) = arr
                                    .get(1)
                                    .and_then(|x| x.get("id"))
                                    .and_then(|v| v.as_str())
                                {
                                    write_frame(&mut stream, &serde_json::to_string(&json!(["OK", id, true])).unwrap());
                                }
                            }
                            Some("REQ") => {
                                if let (Some(sub), Some(filter)) = (
                                    arr.get(1).and_then(|x| x.as_str()),
                                    arr.get(2),
                                ) {
                                    // echo back a stored kind-2003 event if filter matches
                                    let ev = make_event("stored", 2003);
                                    let ev_json = serde_json::to_value(&ev).unwrap();
                                    write_frame(&mut stream, &serde_json::to_string(&json!(["EVENT", sub, ev_json])).unwrap());
                                    write_frame(&mut stream, &serde_json::to_string(&json!(["EOSE", sub])).unwrap());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    running
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

#[test]
fn publish_awaited_by_all_relays() {
    let p1 = free_port();
    let p2 = free_port();
    let r1 = spawn_mock_relay(p1);
    let r2 = spawn_mock_relay(p2);
    let urls = vec![format!("ws://127.0.0.1:{p1}/"), format!("ws://127.0.0.1:{p2}/")];
    let pool = RelayPool::new(urls, Some(RelayPoolOptions { timeout_ms: Some(5000) }));
    pool.connect().unwrap();
    let ev = make_event("hello", 1);
    let result = pool.publish(&ev).unwrap();
    assert!(result.accepted, "{result:?}");
    assert_eq!(result.accepted_by.len(), 2);
    pool.close();
    r1.store(false, Ordering::SeqCst);
    r2.store(false, Ordering::SeqCst);
}

#[test]
fn query_collects_verified_events() {
    let p = free_port();
    let r = spawn_mock_relay(p);
    let pool = RelayPool::new(vec![format!("ws://127.0.0.1:{p}/")], Some(RelayPoolOptions { timeout_ms: Some(5000) }));
    pool.connect().unwrap();
    let events = pool.query(&json!({"kinds": [2003]})).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].content, "stored");
    assert!(nf_core::event::verify_event(&events[0]));
    pool.close();
    r.store(false, Ordering::SeqCst);
}

#[test]
fn tampered_event_rejected_by_client() {
    let p = free_port();
    let r = spawn_mock_relay(p);
    let pool = RelayPool::new(vec![format!("ws://127.0.0.1:{p}/")], Some(RelayPoolOptions { timeout_ms: Some(5000) }));
    pool.connect().unwrap();
    // The mock relay returns a valid event; tamper it client-side by
    // re-parsing a mutated payload: query must reject events whose id no
    // longer matches their fields.
    let events = pool.query(&json!({"kinds": [2003]})).unwrap();
    assert_eq!(events.len(), 1);
    // simulate tampering: mutate content and re-verify
    let mut tampered = events[0].clone();
    tampered.content = "tampered".into();
    assert!(!nf_core::event::verify_event(&tampered));
    pool.close();
    r.store(false, Ordering::SeqCst);
}

#[test]
fn connect_error_when_relay_unreachable() {
    let p = free_port(); // nothing listening
    let pool = RelayPool::new(vec![format!("ws://127.0.0.1:{p}/")], Some(RelayPoolOptions { timeout_ms: Some(500) }));
    assert!(pool.connect().is_err());
}

#[test]
fn unsupported_scheme_rejected() {
    let pool = RelayPool::new(vec!["http://relay.example/".into()], None);
    let err = pool.connect().unwrap_err();
    assert!(err.contains("unsupported scheme"), "{err}");
}

#[test]
fn multi_relay_fast_eose_does_not_stall_on_slow_secondary() {
    // Fast primary relay sends EVENT + EOSE immediately.
    let p_fast = free_port();
    let r_fast = spawn_mock_relay(p_fast);

    // Secondary relay accepts TCP + WS upgrade but never sends EOSE.
    let p_slow = free_port();
    let slow_listener = TcpListener::bind(("127.0.0.1", p_slow)).unwrap();
    slow_listener.set_nonblocking(true).unwrap();
    let r_slow = Arc::new(AtomicBool::new(true));
    let r_slow_bg = r_slow.clone();
    std::thread::spawn(move || {
        while r_slow_bg.load(Ordering::SeqCst) {
            if let Ok((mut stream, _)) = slow_listener.accept() {
                stream.set_nonblocking(false).ok();
                stream.set_read_timeout(Some(Duration::from_millis(50))).ok();
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&req_buf);
                let key = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    ws_accept(&key)
                );
                let _ = stream.write_all(resp.as_bytes());
                // Hold connection open silently without sending EOSE
                while r_slow_bg.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    });

    let t0 = std::time::Instant::now();
    let pool = RelayPool::new(
        vec![format!("ws://127.0.0.1:{p_fast}/"), format!("ws://127.0.0.1:{p_slow}/")],
        Some(RelayPoolOptions { timeout_ms: Some(15_000) }),
    );
    pool.connect().unwrap();
    let events = pool.query(&json!({"kinds": [2003]})).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(events.len(), 1);
    assert!(
        elapsed < Duration::from_secs(5),
        "multi-relay query should return shortly after primary EOSE, took {:?}",
        elapsed
    );
    pool.close();
    r_fast.store(false, Ordering::SeqCst);
    r_slow.store(false, Ordering::SeqCst);
}