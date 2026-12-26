//! Offline seed tests — parity of apps/cli/src/seed.ts.
//! All tests use injected transports, local fixtures and 127.0.0.1 peers;
//! no public relays, trackers, DHT or Hugging Face API are opened.

use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// Serializes every test in this file: one of them mutates process env
/// (NF_ENGINE) and the engine path reads env vars.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// A transport that returns canned model events.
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
        Err("publish not allowed in tests".into())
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

/// Parse every JSON value emitted on the stream (the reference mixes pretty
/// and compact lines).
fn parse_json_stream(out: &str) -> Vec<Value> {
    let mut values = Vec::new();
    let mut de = serde_json::Deserializer::from_str(out);
    loop {
        match serde_json::Value::deserialize(&mut de) {
            Ok(v) => values.push(v),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("EOF") || msg.contains("expected value at line 1 column 0") {
                    break;
                }
                if out.trim().is_empty() {
                    break;
                }
                panic!("parse JSON stream: {e}\n--- output ---\n{out}");
            }
        }
    }
    values
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn free_port() -> u16 {
    use std::net::{Ipv6Addr, SocketAddrV6, UdpSocket};
    for _ in 0..32 {
        let port = if let Ok(v6) = TcpListener::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)) {
            let p = v6.local_addr().expect("addr").port();
            drop(v6);
            p
        } else {
            let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
            let p = l.local_addr().expect("addr").port();
            drop(l);
            p
        };
        let v4_tcp = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).is_ok();
        let v4_udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).is_ok();
        if v4_tcp && v4_udp {
            return port;
        }
    }
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
    l.local_addr().expect("addr").port()
}

fn temp_store(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-seed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn content_for(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect()
}

/// A store fixture: a real file, a hybrid torrent built over it and a
/// kind-2003 event whose infohash and sha256 tags match.
struct Fixture {
    info_hash: String,
    event: Value,
    torrent: Vec<u8>,
}

fn fixture(
    store: &Path,
    file_name: &str,
    model_name: &str,
    size: usize,
    torrent_name: &str,
    piece_length: usize,
    pad_last: bool,
) -> Fixture {
    let content = content_for(size);
    let file_path = store.join(file_name);
    std::fs::write(&file_path, &content).expect("write file");
    let sha = sha256_hex(&content);
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: torrent_name.to_string(),
        files: vec![nf_core::hybrid::HybridFileSource {
            path: file_name.to_string(),
            source: nf_core::hybrid::FileSource::Bytes(content.clone()),
            length: Some(size),
        }],
        piece_length,
        trackers: vec![],
        url_list: vec![],
        comment: None,
        created_by: None,
        creation_date: nf_core::hybrid::CreationDate::Omit,
        private: false,
        pad_last_file: pad_last,
        sha256: true,
        ..Default::default()
    })
    .expect("create torrent");
    let info_hash = torrent.info_hash_v1.clone();
    let input = nf_core::nip35::ModelPublishInput {
        title: model_name.into(),
        model_id: format!("org/{model_name}"),
        info_hash_hex: torrent.info_hash_v1,
        info_hash_v2_hex: Some(torrent.info_hash_v2),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        license: Some("mit".into()),
        architecture: None,
        quantization: None,
        params: None,
        formats: vec!["gguf".into()],
        total_size: Some(size as u64),
        files: vec![nf_core::nip35::ModelFile {
            name: file_name.into(),
            size: size as u64,
            sha256: Some(sha),
            pieces_root: None,
        }],
        trackers: vec![],
        web_seeds: vec![],
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        categories: vec!["openface".into()],
        description: Some("test model".into()),
        seeders: None,
        leechers: None,
        created_at: Some(1700000000),
    };
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
    Fixture {
        info_hash,
        event: serde_json::to_value(&event).unwrap(),
        torrent: torrent.torrent,
    }
}

/// Retry a TCP connect until the the seed listener is up (or deadline passes).
fn wait_connect(port: u16, deadline: Duration) -> bool {
    let start = Instant::now();
    loop {
        if TcpStream::connect_timeout(
            &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(300),
        )
        .is_ok()
        {
            return true;
        }
        if start.elapsed() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- seed_matches_torrent_file_and_seeds_local_peer ----

#[test]
fn seed_matches_torrent_file_and_seeds_local_peer() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = temp_store("torrent-file");
    let fx = fixture(&store, "model.gguf", "model", 40_000, "model", 256 * 1024, false);
    // write the matched .torrent (built over the same bytes) into the store
    std::fs::write(store.join("model.torrent"), &fx.torrent).expect("write torrent");

    let port = free_port();
    let connected = std::thread::spawn(move || wait_connect(port, Duration::from_secs(3)));

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "seed",
            store.to_str().unwrap(),
            "--id",
            "org/model",
            "--bt-port",
            &port.to_string(),
            "--seed-time",
            "1000ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    let connected = connected.join().expect("connect thread");
    assert_eq!(code, 0, "seed must exit 0:\n{out}");
    assert!(connected, "seed listener must be up on port {port}");

    let values = parse_json_stream(&out);
    let seeding = values
        .iter()
        .find(|v| v.get("seeding").is_some())
        .expect("seeding line");
    assert_eq!(seeding["ok"], true);
    assert_eq!(seeding["matchedBy"], "torrent-file");
    assert_eq!(seeding["engine"], "webtorrent");
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    assert_eq!(final_line["ok"], true);
    assert_eq!(final_line["seeded"], true);
}

// ---- seed_rebuilds_hybrid_torrent_from_event_files ----

#[test]
fn seed_rebuilds_hybrid_torrent_from_event_files() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = temp_store("rebuild");
    let fx = fixture(&store, "model.gguf", "model", 40_000, "model", 256 * 1024, false);
    // NO .torrent file in the store — seed must rebuild from the the event files

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "seed",
            store.to_str().unwrap(),
            "--id",
            "org/model",
            "--seed-time",
            "200ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    let seeding = values
        .iter()
        .find(|v| v.get("seeding").is_some())
        .expect("seeding line");
    assert_eq!(seeding["ok"], true);
    assert_eq!(seeding["matchedBy"], "rebuild");
    assert_eq!(seeding["name"], "model");
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    assert_eq!(final_line["ok"], true);
}

// ---- seed_refuses_tampered_local_files ----

#[test]
fn seed_refuses_tampered_local_files() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = temp_store("tampered");
    let fx = fixture(&store, "model.gguf", "model", 40_000, "model", 256 * 1024, false);
    // tamper the local file same size but different bytes (sha256 mismatch)
    let tampered = content_for(40_000)
        .iter()
        .map(|b| b.wrapping_add(1))
        .collect::<Vec<u8>>();
    std::fs::write(store.join("model.gguf"), &tampered).expect("tamper");
    // NO .torrent file — rebuild path reads he tampered file

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "seed",
            store.to_str().unwrap(),
            "--id",
            "org/model",
            "--seed-time",
            "100ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 1, "tampered seed must exit 1:\n{out}");
    // New error shape: "<n> piece(s) missing or corrupt in <dir>; refusing to seed partial data"
    let values = parse_json_stream(&out);
    let err_line = values
        .iter()
        .find(|v| v.get("ok").and_then(|ok| ok.as_bool()) == Some(false) && v.get("error").is_some())
        .expect("error line");
    let err = err_line["error"].as_str().expect("error string");
    assert!(
        err.contains("piece(s) missing or corrupt in") && err.contains("refusing to seed partial data"),
        "tamper error shape expected:\n{err}"
    );
    let canonical_store = nf::util::clean_canonicalize(&store).expect("canonicalize store");
    assert!(
        err.contains(canonical_store.to_str().unwrap()),
        "error carries <dir> (want {}):\n{err}",
        canonical_store.display()
    );
}

// ---- seed_emits_seeding_and_seeded_json_keys ----

#[test]
fn seed_emits_seeding_and_seeded_json_keys() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = temp_store("json-keys");
    let fx = fixture(&store, "model.gguf", "model", 40_000, "model", 256 * 1024, false);
    std::fs::write(store.join("model.torrent"), &fx.torrent).expect("write torrent");

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "seed",
            store.to_str().unwrap(),
            "--id",
            "org/model",
            "--seed-time",
            "150ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    assert!(values.len() >= 2, "seeding + final lines:\n{out}");
    let seeding = values
        .iter()
        .find(|v| v.get("seeding").is_some())
        .expect("seeding line");
    for key in ["ok", "seeding", "modelId", "infoHash", "infoHashV2", "matchedBy", "engine", "transports", "trackers"] {
        assert!(seeding.get(key).is_some(), "seeding line missing key {key}:\n{out}");
    }
    assert_eq!(seeding["modelId"], "org/model");
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    for key in ["ok", "seeded", "infoHash", "reason", "uploaded", "ratio", "seededMs"] {
        assert!(final_line.get(key).is_some(), "final line missing key {key}:\n{out}");
    }
    assert_eq!(final_line["infoHash"], fx.info_hash);
}

// ---- seed_engine_none_exit_1 ----

#[test]
fn seed_engine_none_exit_1() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = temp_store("engine-none");
    let fx = fixture(&store, "model.gguf", "model", 40_000, "model", 256 * 1024, false);
    std::fs::write(store.join("model.torrent"), &fx.torrent).expect("write torrent");

    std::env::set_var("NF_ENGINE", "none");
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let result = run(
        &[
            "seed",
            store.to_str().unwrap(),
            "--id",
            "org/model",
            "--seed-time",
            "100ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");
    let (code, out) = result;
    assert_eq!(code, 1, "engine-none seed must exit 1:\n{out}");
    assert!(
        out.contains("torrent engine unavailable"),
        "engine-unavailable error expected:\n{out}"
    );
}