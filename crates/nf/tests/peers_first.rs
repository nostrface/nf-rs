//! Offline peers-first download tests (goal #7859):
//!   * local tracker + local BitTorrent peer wire success BEFORE web seeds
//!   * web-seed fallback when no peer has the bytes
//!   * `--no-p2p` and `NF_ENGINE=none` open no BitTorrent/tracker socket
//!   * `--no-dht` / `--no-default-trackers` skip those sources
//!   * `--seed` / `--seed-ratio` / `--seed-time` seeding session
//!
//! All tests are offline: the relay is an injected mock transport, the
//! tracker is a local UDP server and the peer is a local TCP server, both
//! bound to 127.0.0.1. No public relays, trackers, DHT or Hugging Face are
//! contacted.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// Serializes env-var-sensitive tests (std::env is process-global).
static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

/// Mock relay transport returning canned events (no sockets).
struct MockTransport {
    events: Vec<nf_core::event::Event>,
}

impl MockTransport {
    fn with_models(events: Vec<Value>) -> Self {
        let evs: Vec<nf_core::event::Event> = events
            .iter()
            .map(|v| serde_json::from_value(v.clone()).expect("event json"))
            .collect();
        MockTransport { events: evs }
    }
}

impl RelayTransport for MockTransport {
    fn query(&self, _relays: &[String], _timeout_ms: u64, _filter: &Value) -> Result<Vec<nf_core::event::Event>, String> {
        Ok(self.events.clone())
    }
    fn publish(&self, _relays: &[String], _timeout_ms: u64, _event: &nf_core::event::Event) -> Result<PublishJson, String> {
        Err("publish not used in these tests".into())
    }
}

fn run(argv: &[&str], transport: &dyn RelayTransport) -> (i32, String) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(&argv, transport, &mut buf).unwrap_or_else(|e| {
        nf::util::write_json_compact(&mut buf, &json!({"ok": false, "error": e.0}));
        1
    });
    (code, String::from_utf8_lossy(&buf).to_string())
}

/// Build a valid signed kind-2003 event with the given files/web seeds/trackers.
fn make_event(
    model_id: &str,
    files: Vec<(&str, Vec<u8>)>,
    web_seeds: Vec<String>,
    flat_web_seeds: Vec<String>,
    trackers: Vec<String>,
) -> Value {
    let total: u64 = files.iter().map(|(_, b)| b.len() as u64).sum();
    let input = nf_core::nip35::ModelPublishInput {
        title: "test model".into(),
        model_id: model_id.into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: None,
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        formats: vec!["gguf".into()],
        total_size: Some(total),
        trackers,
        license: None,
        architecture: None,
        quantization: None,
        params: None,
        files: files
            .iter()
            .map(|(name, bytes)| nf_core::nip35::ModelFile {
                name: (*name).into(),
                size: bytes.len() as u64,
                sha256: Some(nf::util::sha256_hex_bytes(bytes)),
                pieces_root: None,
            })
            .collect(),
        web_seeds,
        flat_web_seeds,
        ipfs_cids: vec![],
        categories: vec![],
        description: Some("test model".into()),
        seeders: None,
        leechers: None,
        created_at: Some(1_700_000_000),
    };
    let mut secret = [0u8; 32];
    secret[31] = 1; // valid secp256k1 scalar (1)
    let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
    serde_json::to_value(&event).unwrap()
}

fn unique_temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-peers-first-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Local BEP-15 UDP tracker bound to 127.0.0.1:0. Logs every announced
/// info hash so tests can prove which trackers were contacted.
struct UdpTracker {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<[u8; 20]>>>,
}

impl UdpTracker {
    fn start(peers: Vec<SocketAddr>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = socket.local_addr().expect("local addr");
        let log = Arc::new(Mutex::new(Vec::new()));
        let s = socket.try_clone().expect("clone");
        let peers = Arc::new(peers);
        let l = log.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf) else { break };
                if n < 36 {
                    continue;
                }
                let info_hash: [u8; 20] = buf[16..36].try_into().expect("info hash");
                l.lock().unwrap().push(info_hash);
                let mut resp = Vec::new();
                resp.extend_from_slice(&1u32.to_be_bytes()); // action: success
                resp.extend_from_slice(&buf[0..8]); // connection_id echo
                resp.extend_from_slice(&buf[12..16]); // transaction_id echo
                resp.extend_from_slice(&(peers.len() as u32).to_be_bytes());
                for p in peers.iter() {
                    if let SocketAddr::V4(v4) = p {
                        resp.extend_from_slice(&v4.ip().octets());
                        resp.extend_from_slice(&v4.port().to_be_bytes());
                    }
                }
                let _ = s.send_to(&resp, from);
            }
        });
        UdpTracker { addr, log }
    }
}

/// Local BitTorrent seed peer bound to 127.0.0.1:0 serving `bytes` over the
/// BEP-10 handshake + BEP-3 request/piece wire.
struct SeedPeer {
    addr: SocketAddr,
    served: Arc<Mutex<usize>>,
}

impl SeedPeer {
    fn start(bytes: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = listener.local_addr().expect("local addr");
        let served = Arc::new(Mutex::new(0usize));
        let s2 = served.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let bytes = bytes.clone();
                let served = s2.clone();
                std::thread::spawn(move || {
                    let _ = serve_seed_conn(&mut stream, &bytes, &served);
                });
            }
        });
        SeedPeer { addr, served }
    }
}

fn serve_seed_conn(stream: &mut TcpStream, bytes: &[u8], served: &Mutex<usize>) -> std::io::Result<()> {
    let mut hs = [0u8; 68];
    if stream.read_exact(&mut hs).is_err() {
        return Ok(());
    }
    let mut resp = Vec::with_capacity(68);
    resp.push(19);
    resp.extend_from_slice(b"BitTorrent protocol");
    resp.extend_from_slice(&[0u8; 8]);
    resp.extend_from_slice(&hs[28..48]);
    resp.extend_from_slice(b"-NFSEED0000000000000");
    stream.write_all(&resp)?;
    stream.write_all(&[0, 0, 0, 1, 1])?; // unchoke
    let mut len_buf = [0u8; 4];
    loop {
        if stream.read_exact(&mut len_buf).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue;
        }
        if len > 1 << 21 {
            return Ok(());
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            return Ok(());
        }
        if payload[0] == 6 && payload.len() >= 13 {
            let begin = u32::from_be_bytes(payload[5..9].try_into().unwrap()) as usize;
            let length = u32::from_be_bytes(payload[9..13].try_into().unwrap()) as usize;
            let end = std::cmp::min(begin + length, bytes.len());
            if begin >= bytes.len() {
                continue;
            }
            let mut msg = Vec::with_capacity(9 + end - begin);
            msg.extend_from_slice(&((9 + (end - begin)) as u32).to_be_bytes());
            msg.push(7);
            msg.extend_from_slice(&0u32.to_be_bytes());
            msg.extend_from_slice(&(begin as u32).to_be_bytes());
            msg.extend_from_slice(&bytes[begin..end]);
            if stream.write_all(&msg).is_err() {
                return Ok(());
            }
            *served.lock().unwrap() += 1;
        }
    }
}

/// Minimal local HTTP web-seed server bound to 127.0.0.1:0 with Range support.
struct TestServer {
    base: String,
    routes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl TestServer {
    fn start() -> Self {
        std::env::set_var("NF_ALLOW_LOOPBACK_WEBSEEDS", "1");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("local addr").port();
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let r2 = routes.clone();
        let l2 = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let routes = r2.clone();
                let log = l2.clone();
                std::thread::spawn(move || {
                    let _ = serve_http_conn(&mut stream, &routes, &log);
                });
            }
        });
        TestServer {
            base: format!("http://127.0.0.1:{port}"),
            routes,
            log,
        }
    }
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn serve_http_conn(
    stream: &mut TcpStream,
    routes: &Mutex<HashMap<String, Vec<u8>>>,
    log: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let req_line = head.split("\r\n").next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("");
    log.lock().unwrap().push(path.to_string());
    let decoded = pct_decode(path);
    let Some(bytes) = routes.lock().unwrap().get(&decoded).cloned() else {
        stream.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")?;
        return Ok(());
    };
    stream.write_all(
        format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len()).as_bytes(),
    )?;
    stream.write_all(&bytes)?;
    Ok(())
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("free port");
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn content_16k() -> Vec<u8> {
    (0..16_384u32).map(|i| (i * 7 % 251) as u8).collect()
}

// ---- 1. local tracker + peer success BEFORE web seeds ----

#[test]
fn tracker_peer_success_before_webseeds() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");

    let content = content_16k();
    let peer = SeedPeer::start(content.clone());
    let tracker = UdpTracker::start(vec![peer.addr]);

    // web seed points at a closed port: if the engine did not use the peers,
    // the fallback would fail and this test would fail.
    let dir = unique_temp("p2p-success");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec!["http://127.0.0.1:1".into()],
        vec![],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--tracker",
            &format!("udp://{}", tracker.addr),
            "--no-default-trackers",
            "--no-dht",
            "--peer-timeout",
            "2s",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true, "{out}");
    assert_eq!(v["p2p"]["used"], true, "{out}");
    assert_eq!(v["p2p"]["peers"], 1, "{out}");
    assert!(v["p2p"]["downloaded"].as_u64().unwrap_or(0) >= content.len() as u64, "{out}");
    let results = v["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "verified", "{out}");
    assert_eq!(results[0]["source"], "p2p", "{out}");
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content);
    // exactly one announce reached the local tracker with the event infohash
    let log = tracker.log.lock().unwrap();
    assert_eq!(log.len(), 1, "expected one tracker announce, got {:?}", log.len());
    assert_eq!(log[0], [0xaa; 20]);
}

// ---- 2. web-seed fallback when no peer has the bytes ----

#[test]
fn webseed_fallback_when_peer_lacks_bytes() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");

    let content = content_16k();
    let wrong: Vec<u8> = b"wrong bytes entirely".to_vec(); // peer serves garbage
    let peer = SeedPeer::start(wrong.clone());
    let tracker = UdpTracker::start(vec![peer.addr]);
    let server = TestServer::start();
    server.routes.lock().unwrap().insert("/model.gguf".into(), content.clone());

    let dir = unique_temp("fallback");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![],
        vec![format!("{}/", server.base)],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--tracker",
            &format!("udp://{}", tracker.addr),
            "--no-default-trackers",
            "--no-dht",
            "--peer-timeout",
            "2s",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true, "{out}");
    // The engine ran (tracker answered, peer discovered but served garbage),
    // so the reference engineReport shape applies (download.ts:519-527):
    // used:true with complete:false and the fetch failure under "error".
    assert_eq!(v["p2p"]["used"], true, "{out}");
    assert_eq!(v["p2p"]["complete"], false, "{out}");
    assert!(v["p2p"]["error"].as_str().is_some(), "{out}");
    let results = v["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "verified", "{out}");
    assert_eq!(results[0]["source"], "http", "{out}");
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content);
}

// ---- 3. --no-p2p and NF_ENGINE=none open no BitTorrent/tracker socket ----

#[test]
fn no_p2p_and_engine_none_open_no_bt_socket() {
    let _guard = env_lock();

    let content = content_16k();
    let peer = SeedPeer::start(content.clone());
    let tracker = UdpTracker::start(vec![peer.addr]);
    let server = TestServer::start();
    server.routes.lock().unwrap().insert("/model.gguf".into(), content.clone());

    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![],
        vec![format!("{}/", server.base)],
        vec![format!("udp://{}", tracker.addr)], // event tracker tag
    );

    // --no-p2p: engine must not be loaded at all → no tracker/peer socket
    let dir = unique_temp("no-p2p");
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");
    let t = MockTransport::with_models(vec![ev.clone()]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--no-p2p",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["p2p"]["used"], false, "{out}");
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content);
    assert_eq!(tracker.log.lock().unwrap().len(), 0, "--no-p2p must not announce to any tracker");

    // NF_ENGINE=none: web seeds only, no BitTorrent/DHT/tracker socket
    std::env::set_var("NF_ENGINE", "none");
    let dir2 = unique_temp("engine-none");
    let t2 = MockTransport::with_models(vec![ev]);
    let (code2, out2) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir2.to_str().unwrap(),
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t2,
    );
    assert_eq!(code2, 0, "{out2}");
    let v2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(v2["p2p"]["used"], false, "{out2}");
    assert_eq!(std::fs::read(dir2.join("model.gguf")).unwrap(), content);
    assert_eq!(tracker.log.lock().unwrap().len(), 0, "NF_ENGINE=none must not announce to any tracker");
    std::env::remove_var("NF_ENGINE");
}

// ---- 4. --no-dht / --no-default-trackers skip those sources ----

#[test]
fn no_dht_no_default_trackers_skip_sources() {
    let _guard = env_lock();

    // source-plan unit checks: defaults dropped with --no-default-trackers,
    // DHT off with --no-dht
    let opts_dht_on = nf::util::EngineOptions {
        dht: true,
        ..Default::default()
    };
    let opts_dht_off = nf::util::EngineOptions {
        dht: false,
        ..Default::default()
    };
    let plan_with_defaults = nf::engine::plan_sources(&opts_dht_on, &["udp://127.0.0.1:9".into()], &[], false);
    assert!(plan_with_defaults.dht);
    for t in nf_core::trackers::DEFAULT_TRACKERS {
        assert!(
            plan_with_defaults.trackers.iter().any(|x| x == t),
            "defaults expected without --no-default-trackers"
        );
    }
    let plan_no_defaults = nf::engine::plan_sources(&opts_dht_off, &["udp://127.0.0.1:9".into()], &["udp://127.0.0.1:10".into()], true);
    assert!(!plan_no_defaults.dht, "--no-dht must disable the DHT source");
    assert_eq!(
        plan_no_defaults.trackers,
        vec!["udp://127.0.0.1:9".to_string(), "udp://127.0.0.1:10".to_string()],
        "--no-default-trackers must drop DEFAULT_TRACKERS"
    );

    // CLI-level: with --no-default-trackers --no-dht only the local tracker
    // is contacted, and the download succeeds via the local peer
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");
    let content = content_16k();
    let peer = SeedPeer::start(content.clone());
    let tracker = UdpTracker::start(vec![peer.addr]);
    let dir = unique_temp("skip-sources");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![],
        vec![],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--tracker",
            &format!("udp://{}", tracker.addr),
            "--no-default-trackers",
            "--no-dht",
            "--peer-timeout",
            "2s",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["p2p"]["used"], true, "{out}");
    assert_eq!(tracker.log.lock().unwrap().len(), 1, "only the local tracker may be announced");
}

// ---- 5. --seed / --seed-ratio / --seed-time seeding session ----

#[test]
fn seed_serves_pieces_until_ratio() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");

    let content = content_16k();
    let peer = SeedPeer::start(content.clone());
    let tracker = UdpTracker::start(vec![peer.addr]);
    let bt_port = free_port();

    // leecher connects to the engine's seeding socket and pulls one piece
    let leecher_result = Arc::new(Mutex::new(None::<Vec<u8>>));
    let leecher_ok = leecher_result.clone();
    let leecher_thread = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if std::time::Instant::now() > deadline {
                return;
            }
            match TcpStream::connect(("127.0.0.1", bt_port)) {
                Ok(mut stream) => {
                    let mut hs = Vec::new();
                    hs.push(19);
                    hs.extend_from_slice(b"BitTorrent protocol");
                    hs.extend_from_slice(&[0u8; 8]);
                    hs.extend_from_slice(&[0xaa; 20]);
                    hs.extend_from_slice(b"-NFLEECH000000000000");
                    if stream.write_all(&hs).is_err() {
                        return;
                    }
                    let mut resp = [0u8; 68];
                    if stream.read_exact(&mut resp).is_err() {
                        return;
                    }
                    // request piece 0, offset 0, full file
                    let mut req = Vec::new();
                    req.extend_from_slice(&13u32.to_be_bytes());
                    req.push(6);
                    req.extend_from_slice(&0u32.to_be_bytes());
                    req.extend_from_slice(&0u32.to_be_bytes());
                    req.extend_from_slice(&(content_16k().len() as u32).to_be_bytes());
                    if stream.write_all(&req).is_err() {
                        return;
                    }
                    let mut len_buf = [0u8; 4];
                    loop {
                        if stream.read_exact(&mut len_buf).is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 {
                            continue;
                        }
                        let mut payload = vec![0u8; len];
                        if stream.read_exact(&mut payload).is_err() {
                            return;
                        }
                        if payload[0] == 7 {
                            *leecher_ok.lock().unwrap() = Some(payload[9..].to_vec());
                            return;
                        }
                    }
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    });

    let dir = unique_temp("seeding");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![],
        vec![],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--tracker",
            &format!("udp://{}", tracker.addr),
            "--no-default-trackers",
            "--no-dht",
            "--peer-timeout",
            "2s",
            "--seed",
            "--seed-ratio",
            "0.5",
            "--seed-time",
            "5s",
            "--bt-port",
            &bt_port.to_string(),
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let mut de = serde_json::Deserializer::from_str(&out);
    let v: Value = serde::Deserialize::deserialize(&mut de).unwrap();
    assert_eq!(v["p2p"]["used"], true, "{out}");
    // seeding line appended after the main JSON
    assert!(out.contains("\"seeded\": true"), "{out}");
    assert!(out.contains("\"seededMs\""), "{out}");
    let _ = leecher_thread.join();
    let got = leecher_result.lock().unwrap().clone();
    assert_eq!(
        got,
        Some(content.clone()),
        "seeding session must serve the verified piece bytes"
    );
}


// ---- 6. --upload-limit is enforced as a real aggregate bytes/sec cap ----
//
// Fails on the pre-throttle engine: the 16 KiB file was served instantly
// instead of being paced to 4 KiB/s (~4 s).

#[test]
fn seed_upload_limit_caps_bytes_per_second() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");

    let content = content_16k(); // 16_384 bytes
    let bt_port = free_port();
    let opts = nf::util::EngineOptions {
        dht: false,
        upload_limit: Some(4_096), // 4 KiB/s → 16 KiB file needs ~4 s
        ..Default::default()
    };
    let eng = nf::engine::load_engine(&opts).expect("engine loads");
    let files = vec![nf::engine::P2pFile {
        name: "model.gguf".to_string(),
        size: content.len() as u64,
        sha256: nf::util::sha256_hex_bytes(&content),
    }];
    let policy = nf::util::SeedPolicy {
        ratio: Some(1.0),
        time_ms: Some(6_000),
    };

    let got = Arc::new(Mutex::new(None::<(Vec<u8>, std::time::Duration)>));
    let got2 = got.clone();
    let payload = content.clone();
    let leecher = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if std::time::Instant::now() > deadline {
                return;
            }
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", bt_port)) {
                let t0 = std::time::Instant::now();
                let mut hs = Vec::new();
                hs.push(19);
                hs.extend_from_slice(b"BitTorrent protocol");
                hs.extend_from_slice(&[0u8; 8]);
                hs.extend_from_slice(&[0xaa; 20]);
                hs.extend_from_slice(b"-NFLEECH000000000000");
                if stream.write_all(&hs).is_err() {
                    continue;
                }
                let mut resp = [0u8; 68];
                if stream.read_exact(&mut resp).is_err() {
                    continue;
                }
                let mut req = Vec::new();
                req.extend_from_slice(&13u32.to_be_bytes());
                req.push(6);
                req.extend_from_slice(&0u32.to_be_bytes());
                req.extend_from_slice(&0u32.to_be_bytes());
                req.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                if stream.write_all(&req).is_err() {
                    continue;
                }
                let mut len_buf = [0u8; 4];
                loop {
                    if stream.read_exact(&mut len_buf).is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        continue;
                    }
                    let mut block = vec![0u8; len];
                    if stream.read_exact(&mut block).is_err() {
                        break;
                    }
                    if block[0] == 7 {
                        *got2.lock().unwrap() = Some((block[9..].to_vec(), t0.elapsed()));
                        return;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });

    let stats = eng
        .seed(&"aa".repeat(20), &files, &[content.clone()], &policy, bt_port)
        .expect("seed session");
    let _ = leecher.join();
    let (bytes, elapsed) = got
        .lock()
        .unwrap()
        .clone()
        .expect("leecher received the seeded bytes");
    assert_eq!(bytes, content, "served bytes must match the seeded file");
    assert!(stats.uploaded >= content.len() as u64, "{stats:?}");
    // 16 KiB at 4 KiB/s must take ~4 s; without the cap it finishes instantly
    assert!(
        elapsed >= std::time::Duration::from_millis(3_000),
        "--upload-limit 4K not enforced: 16 KiB transferred in {elapsed:?}"
    );
}

// ---- 7. local BEP-5 DHT queried before web seeds when tracker peers lack the bytes ----

/// Local BEP-5 DHT fixture bound to 127.0.0.1:0: decodes each query, logs
/// (info_hash, q), answers `get_peers` with the compact peers given.
struct DhtFixture {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<([u8; 20], String)>>>,
}

impl DhtFixture {
    fn start(peers: Vec<SocketAddr>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = socket.local_addr().expect("local addr");
        let log = Arc::new(Mutex::new(Vec::new()));
        let s = socket.try_clone().expect("clone");
        let peers = Arc::new(peers);
        let l = log.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf) else { break };
                let Ok(value) = nf_core::bencode::bdecode(&buf[..n]) else { continue };
                let q = value.get("q").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let t = value.get("t").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let info_hash = value
                    .get("a")
                    .and_then(|a| a.get("info_hash"))
                    .and_then(|v| v.as_bytes())
                    .and_then(|b| <[u8; 20]>::try_from(b).ok());
                if let Some(ih) = info_hash {
                    l.lock().unwrap().push((ih, q.clone()));
                }
                if q != "get_peers" {
                    continue;
                }
                // r: { id, values: [compact 6-byte peers...] }
                let mut vals = Vec::new();
                for p in peers.iter() {
                    if let SocketAddr::V4(v4) = p {
                        let mut c = Vec::new();
                        c.extend_from_slice(&v4.ip().octets());
                        c.extend_from_slice(&v4.port().to_be_bytes());
                        vals.push(nf_core::bencode::bencode_raw_string(&c));
                    }
                }
                let mut r = nf_core::bencode::Bencodable::Dict(Vec::new());
                r.set("id", nf_core::bencode::bencode_raw_string(&[0u8; 20]));
                r.set(
                    "values",
                    nf_core::bencode::Bencodable::List(vals),
                );
                let mut resp = nf_core::bencode::Bencodable::Dict(Vec::new());
                resp.set("t", nf_core::bencode::Bencodable::Str(t));
                resp.set("y", nf_core::bencode::Bencodable::Str("r".into()));
                resp.set("r", r);
                let out = nf_core::bencode::bencode(&resp);
                let _ = s.send_to(&out, from);
            }
        });
        DhtFixture { addr, log }
    }
}

#[test]
fn dht_query_before_webseeds_when_tracker_peer_lacks_bytes() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");

    let content = content_16k();
    // the tracker peer serves garbage (sha256 mismatch → no bytes from it)
    let bad_peer = SeedPeer::start(b"wrong bytes entirely".to_vec());
    let tracker = UdpTracker::start(vec![bad_peer.addr]);
    // the local DHT knows the peer that actually has the bytes
    let good_peer = SeedPeer::start(content.clone());
    let dht = DhtFixture::start(vec![good_peer.addr]);
    std::env::set_var("NF_DHT_NODE", format!("{}", dht.addr));

    // web seed points at a closed port: only the DHT-discovered peer can win
    let dir = unique_temp("dht-before-webseeds");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec!["http://127.0.0.1:1".into()],
        vec![],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--tracker",
            &format!("udp://{}", tracker.addr),
            "--no-default-trackers",
            "--peer-timeout",
            "2s",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    std::env::remove_var("NF_DHT_NODE");
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["p2p"]["used"], true, "{out}");
    let results = v["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "verified", "{out}");
    assert_eq!(results[0]["source"], "p2p", "{out}");
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content);
    // exactly one BEP-5 get_peers query reached the local DHT with the event infohash
    let log = dht.log.lock().unwrap();
    assert_eq!(log.len(), 1, "expected one DHT get_peers query, got {log:?}");
    assert_eq!(log[0].0, [0xaa; 20]);
    assert_eq!(log[0].1, "get_peers");
}

#[test]
fn no_dht_flag_sends_no_dht_datagram() {
    let _guard = env_lock();
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");
    // bootstrap configured but --no-dht must silence the DHT completely
    let dht = DhtFixture::start(vec![]);
    std::env::set_var("NF_DHT_NODE", format!("{}", dht.addr));

    let content = content_16k();
    let server = TestServer::start();
    server.routes.lock().unwrap().insert("/model.gguf".into(), content.clone());

    let dir = unique_temp("no-dht-datagram");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![],
        vec![format!("{}/", server.base)],
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--no-dht",
            "--peer-timeout",
            "2s",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    std::env::remove_var("NF_DHT_NODE");
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    // The engine is constructed and runs (p2p enabled, event has a v1
    // infohash), so the reference engineReport shape applies
    // (download.ts:519-527): used:true with complete:false and the fetch
    // failure in `error` — NOT the never-attempted {used:false} shape.
    assert_eq!(v["p2p"]["used"], true, "{out}");
    assert_eq!(v["p2p"]["complete"], false, "{out}");
    assert_eq!(
        v["p2p"]["error"],
        "no peers answered the tracker announces",
        "{out}"
    );
    let results = v["results"].as_array().unwrap();
    assert_eq!(results[0]["source"], "http", "{out}");
    assert!(
        dht.log.lock().unwrap().is_empty(),
        "--no-dht must send no DHT datagram"
    );
}
