//! Minimal BEP-5 DHT node — local only (goal #7859).
//!
//! The engine binds a UDP socket to 127.0.0.1 and, when DHT is enabled
//! (no `--no-dht`), queries a local bootstrap node with a BEP-5 `get_peers`
//! query before the caller falls back to web seeds. There is no public
//! bootstrap list: the only bootstrap is a literal loopback `host:port` from
//! `NF_DHT_NODE`/`OW_DHT_NODE`, and `get_peers` refuses every non-loopback
//! address, so this offline build never sends a DHT datagram to the public
//! DHT. With `--no-dht` the query is skipped entirely (no datagram is sent).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use nf_core::bencode::{bdecode, bencode, bencode_raw_string, Bencodable};

/// 20-byte node ID from time^pid xorshift (no rand crate needed).
fn node_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 32;
    let mut x = seed | 1;
    for b in id.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }
    id
}

/// Short BEP-5 transaction id (a string, per BEP-15/BEP-5 convention).
fn txn_id() -> String {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 16;
    let mut x = seed | 1;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    format!("{}", (x & 0xffff) | 1)
}

/// A local BEP-5 DHT node bound to 127.0.0.1.
pub struct DhtNode {
    socket: UdpSocket,
    id: [u8; 20],
}

impl DhtNode {
    /// Bind the local DHT node to 127.0.0.1:0 — never 0.0.0.0/public.
    pub fn bind_local() -> Result<Self, String> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("dht bind 127.0.0.1: {e}"))?;
        Ok(DhtNode {
            socket,
            id: node_id(),
        })
    }

    /// The node's 20-byte BEP-5 id.
    pub fn id(&self) -> &[u8; 20] {
        &self.id
    }

    /// BEP-5 `get_peers` query against a local bootstrap node. Returns the
    /// compact peers (6-byte ip/port) announced in `r.values` (list of
    /// compact peer strings) or `r.nodes` (20-byte id + 6-byte addr each).
    pub fn get_peers(
        &self,
        info_hash: &[u8; 20],
        bootstrap: SocketAddr,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, String> {
        let SocketAddr::V4(v4) = bootstrap else {
            return Err("dht bootstrap must be an IPv4 loopback address".into());
        };
        if !v4.ip().is_loopback() {
            return Err(format!(
                "dht bootstrap {bootstrap} is not 127.0.0.1 (no public bootstrap in this offline build)"
            ));
        }
        let t = txn_id();
        let mut a = Bencodable::Dict(Vec::new());
        a.set("info_hash", bencode_raw_string(info_hash));
        a.set("id", bencode_raw_string(&self.id));
        let mut msg = Bencodable::Dict(Vec::new());
        msg.set("t", Bencodable::Str(t.clone()));
        msg.set("y", Bencodable::Str("q".into()));
        msg.set("q", Bencodable::Str("get_peers".into()));
        msg.set("a", a);
        let query = bencode(&msg);

        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("dht timeout: {e}"))?;
        self.socket
            .send_to(&query, bootstrap)
            .map_err(|e| format!("dht send {bootstrap}: {e}"))?;
        let mut buf = [0u8; 2048];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("dht recv {bootstrap}: {e}"))?;
        let value = bdecode(&buf[..n])?;
        let resp_t = value.get("t").and_then(|v| v.as_str()).unwrap_or("");
        if resp_t != t {
            return Err(format!("dht {bootstrap}: transaction mismatch"));
        }
        let Some(r) = value.get("r") else {
            return Err(format!("dht {bootstrap}: response has no r dict"));
        };
        let mut peers = Vec::new();
        if let Some(vals) = r.get("values").and_then(|v| v.as_list()) {
            for v in vals {
                if let Some(bytes) = v.as_bytes() {
                    if let Some(p) = compact_peer(bytes) {
                        peers.push(p);
                    }
                }
            }
        }
        if let Some(nodes) = r.get("nodes").and_then(|v| v.as_bytes()) {
            for chunk in nodes.chunks(26) {
                if chunk.len() == 26 {
                    if let Some(p) = compact_peer(&chunk[20..26]) {
                        peers.push(p);
                    }
                }
            }
        }
        Ok(peers)
    }
}

fn compact_peer(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() != 6 {
        return None;
    }
    let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    let port = u16::from_be_bytes([bytes[4], bytes[5]]);
    Some(SocketAddr::new(ip.into(), port))
}

/// Local DHT bootstrap from `NF_DHT_NODE`/`OW_DHT_NODE`: a literal
/// loopback `host:port` only. `None` means no bootstrap is configured, so
/// the engine sends no DHT datagram at all (no public bootstrap exists).
pub fn bootstrap_from_env() -> Option<SocketAddr> {
    let raw = std::env::var("NF_DHT_NODE")
        .ok()
        .or_else(|| std::env::var("OW_DHT_NODE").ok())?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (host, port) = raw.rsplit_once(':')?;
    let ip: Ipv4Addr = host.parse().ok()?;
    if !ip.is_loopback() {
        // no public bootstrap in this offline build — refuse non-loopback
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some(SocketAddr::new(ip.into(), port))
}