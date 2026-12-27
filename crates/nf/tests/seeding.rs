//! Offline seeding tests for goal #7859 item-5 parity deltas (facts #8128/#8129):
//!   * the final `nf seed` line emits {ok,seeded,infoHash,reason,uploaded,ratio,seededMs}
//!     (download.ts:396-402 seedUntil spread) with reason ∈ {ratio,time,stopped};
//!   * bare `--seed` (no --seed-ratio/--seed-time) seeds CONTINUOUSLY past one
//!     50ms poll interval (download.ts:395 "{} = until stop/SIGINT"), bounded for
//!     the offline suite by the NF_SEED_MAX_MS test hook;
//!   * an incomplete/corrupt local session emits the reference shape
//!     {ok:false,error:"<n> piece(s) missing or corrupt in <dir>; refusing to seed
//!     partial data",infoHash} with exit 1 (seed.ts:253-259);
//!   * `download --seed` after a web-seed-only download with the engine disabled
//!     emits the "cannot seed: BitTorrent engine unavailable" warning and does
//!     NOT set "seeding":true (download.ts:573-597/606).
//!
//! All tests are offline: the relay is an injected mock transport and any web
//! seed is a local HTTP server bound to 127.0.0.1. No public relayers,
//! trackers, DHT or Hugging Face are contacted.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// Serializes tests that mutate process-global env vars (NF_ENGINE /
/// NF_SEED_MAX_MS) so parallel tests don't leak settings into each other.
static ENV_LOCK: Mutex<()> = Mutex::new(());
fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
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

fn unique_temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-seeding-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn secret_seed(n: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = n;
    s
}

/// Build a single-file torrent (piece_length 16384); returns (torrent bytes, v1 infohash).
fn build_single_file_torrent(name: &str, content: &[u8]) -> (Vec<u8>, String) {
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: name.to_string(),
        files: vec![nf_core::hybrid::HybridFileSource {
            path: "model.gguf".to_string(),
            source: nf_core::hybrid::FileSource::Bytes(content.to_vec()),
            length: Some(content.len()),
        }],
        piece_length: 16384,
        trackers: vec![],
        url_list: vec![],
        comment: None,
        created_by: None,
        creation_date: nf_core::hybrid::CreationDate::Omit,
        private: false,
        pad_last_file: false,
        sha256: true,
        ..Default::default()
    })
    .expect("create torrent");
    (torrent.torrent.clone(), torrent.info_hash_v1)
}

/// Create a store dir with the model file, optionally a matching .torrent, and a
/// signed kind-2003 seed event whose infoHash matches the torrent. With
/// `write_torrent=false` the store has no .torrent, forcing match_torrent down
/// the rebuild path where the sha256 trust check runs.
fn seed_model(name: &str, content: Vec<u8>, write_torrent: bool) -> (std::path::PathBuf, Value) {
    let dir = unique_temp(name);
    std::fs::write(dir.join("model.gguf"), &content).unwrap();
    let (torrent_bytes, infohash_v1) = build_single_file_torrent(name, &content);
    // write the .torrent so match_torrent matches it by infohash scan
    if write_torrent {
        std::fs::write(dir.join("model.torrent"), &torrent_bytes).unwrap();
    }
    let sha = nf::util::sha256_hex_bytes(&content);
    let total = content.len() as u64;
    let input = nf_core::nip35::ModelPublishInput {
        title: name.into(),
        model_id: format!("org/{name}"),
        info_hash_hex: infohash_v1,
        info_hash_v2_hex: None,
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        license: Some("mit".into()),
        architecture: None,
        quantization: None,
        params: None,
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: total,
            sha256: Some(sha),
            pieces_root: None,
        }],
        web_seeds: vec![],
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        trackers: vec![],
        categories: vec![],
        description: Some("test".into()),
        seeders: None,
        leechers: None,
        created_at: Some(1_700_000_000),
        formats: vec!["gguf".into()],
        total_size: Some(total),
    };
    let event = nf_core::nip35::create_model_event(&input, &secret_seed(2)).expect("event");
    let ev = serde_json::to_value(&event).unwrap();
    let id = ev["id"].as_str().unwrap();
    std::fs::write(
        dir.join(format!("seed_{id}.json")),
        serde_json::to_vec_pretty(&ev).unwrap(),
    )
    .unwrap();
    (dir, ev)
}

fn last_json_line(out: &str) -> Value {
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .last()
        .expect("at least one line")
        .parse()
        .expect("last line is JSON")
}

fn key_set(v: &Value) -> Vec<String> {
    v.as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect()
}

const SEED_KEYS: [&str; 7] = ["ok", "seeded", "infoHash", "reason", "uploaded", "ratio", "seededMs"];

// ---- (1) final seeded line exact key set + bare --seed continuous past one poll ----

#[test]
fn seeded_line_exact_keys_and_bare_seed_is_continuous() {
    let _g = env_guard();
    // deterministic bound for the offline suite (no signal needed); engine
    // must be available so the seed session actually starts.
    std::env::set_var("NF_SEED_MAX_MS", "400");
    let content = b"seedable bytes for continuous seeding".to_vec();
    let (dir, ev) = seed_model("continuous", content, true);
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &["seed", dir.to_str().unwrap(), "--id", "org/continuous", "--relay", "ws://127.0.0.1:1"],
        &t,
    );
    std::env::remove_var("NF_SEED_MAX_MS");
    assert_eq!(code, 0, "{out}");
    let v = last_json_line(&out);
    // exact key set per download.ts:396-402 (seedUntil spread)
    assert_eq!(
        key_set(&v),
        SEED_KEYS.to_vec(),
        "final seeded line key set: {v}"
    );
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["seeded"], json!(true));
    assert_eq!(v["reason"], json!("stopped"));
    // bare --seed (no ratio/time) must keep serving past one 50ms poll interval:
    // the NF_SEED_MAX_MS=400 bound proves the loop ran ~400ms, not 0ms.
    assert!(
        v["seededMs"].as_u64().unwrap() >= 300,
        "bare --seed must seed continuously past one poll interval, got seededMs={}: {v}",
        v["seededMs"]
    );
}

// ---- (1) reason = time when --seed-time is set ----

#[test]
fn seeded_line_reason_is_time() {
    let _g = env_guard();
    let content = b"seedable bytes".to_vec();
    let (dir, ev) = seed_model("time", content, true);
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &["seed", dir.to_str().unwrap(), "--id", "org/time", "--seed-time", "200ms", "--relay", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v = last_json_line(&out);
    assert_eq!(key_set(&v), SEED_KEYS.to_vec(), "key set: {v}");
    assert_eq!(v["reason"], json!("time"));
}

// ---- (2) incomplete-session error shape (seed.ts:253-259) ----

#[test]
fn incomplete_session_error_shape_with_infohash() {
    let _g = env_guard();
    let content = b"original content".to_vec();
    // no .torrent in the store -> match_torrent rebuilds and runs the sha256
    // trust check, which must emit the reference incomplete-session shape.
    let (dir, ev) = seed_model("incomplete", content, false);
    // tamper: replace the bytes with DIFFERENT content of the SAME length
    // (16 bytes) so the failure is the sha256 trust check, not a size mismatch.
    std::fs::write(dir.join("model.gguf"), b"XXXXXXXXXXXXXXXX").unwrap();
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &["seed", dir.to_str().unwrap(), "--id", "org/incomplete", "--relay", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1, "incomplete session exits 1: {out}");
    let v = last_json_line(&out);
    // exact key set per seed.ts:253-259
    assert_eq!(key_set(&v), vec!["ok", "error", "infoHash"], "incomplete-session key set: {v}");
    assert_eq!(v["ok"], json!(false));
    let err = v["error"].as_str().expect("error string");
    assert!(
        err.contains("piece(s) missing or corrupt in") && err.contains("refusing to seed partial data"),
        "error message parity: {err}"
    );
    let expected_dir = nf::util::clean_canonicalize(&dir).unwrap_or_else(|_| dir.clone());
    assert!(
        err.contains(expected_dir.to_string_lossy().as_ref()),
        "error carries <dir>: {err}"
    );
    // infoHash key present and is a valid 40-char hex string (the actual torrent infohash)
    let ih = v["infoHash"].as_str().expect("infoHash string");
    assert_eq!(ih.len(), 40, "infoHash is 40 hex chars: {ih}");
    assert!(ih.chars().all(|c| c.is_ascii_hexdigit()), "infoHash is hex: {ih}");
}

// ---- (3) download --seed after web-seed-only download: engine unavailable warning ----

/// Minimal local HTTP web-seed server bound to 127.0.0.1:0.
struct TestServer {
    base: String,
    routes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl TestServer {
    fn start() -> Self {
        std::env::set_var("NF_ALLOW_LOOPBACK_WEBSEEDS", "1");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("local addr").port();
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let r2 = routes.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let routes = r2.clone();
                let _ = std::thread::spawn(move || {
                    let _ = serve_conn(&mut stream, &routes);
                });
            }
        });
        TestServer {
            base: format!("http://127.0.0.1:{port}"),
            routes,
        }
    }
}

fn serve_conn(stream: &mut TcpStream, routes: &Mutex<HashMap<String, Vec<u8>>>) -> std::io::Result<()> {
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
    let bytes = routes.lock().unwrap().get(path).cloned();
    let Some(bytes) = bytes else {
        stream.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")?;
        return Ok(());
    };
    stream.write_all(
        format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len()).as_bytes(),
    )?;
    stream.write_all(&bytes)?;
    Ok(())
}

fn make_download_event(model_id: &str, content: Vec<u8>, flat_web_seeds: Vec<String>) -> Value {
    let sha = nf::util::sha256_hex_bytes(&content);
    let total = content.len() as u64;
    let input = nf_core::nip35::ModelPublishInput {
        title: "test model".into(),
        model_id: model_id.into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: None,
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        license: Some("mit".into()),
        architecture: None,
        quantization: None,
        params: None,
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: total,
            sha256: Some(sha),
            pieces_root: None,
        }],
        web_seeds: vec![],
        flat_web_seeds,
        ipfs_cids: vec![],
        trackers: vec![],
        categories: vec![],
        description: Some("test model".into()),
        seeders: None,
        leechers: None,
        created_at: Some(1_700_000_000),
        formats: vec!["gguf".into()],
        total_size: Some(total),
    };
    let event = nf_core::nip35::create_model_event(&input, &secret_seed(1)).expect("event");
    serde_json::to_value(&event).unwrap()
}

#[test]
fn download_webseed_seed_engine_unavailable_warning() {
    let _g = env_guard();
    std::env::set_var("NF_ENGINE", "none");
    let content = b"webseed only bytes".to_vec();
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/model.gguf".into(), content.clone());
    let dir = unique_temp("ws-seed");
    let ev = make_download_event("org/ws", content, vec![format!("{}/", server.base)]);
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/ws",
            "--dir",
            dir.to_str().unwrap(),
            "--seed",
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).expect("download JSON");
    assert_eq!(v["ok"], json!(true), "{out}");
    // engine disabled -> no seed session starts -> "seeding" must NOT be set
    assert!(
        v.get("seeding").is_none(),
        "seeding must not be set when no session starts: {v}"
    );
    let warnings = v["warnings"].as_array().expect("warnings array");
    assert!(
        warnings.iter().any(|w| w.as_str() == Some("cannot seed: BitTorrent engine unavailable")),
        "engine-unavailable warning parity: {warnings:?}"
    );
}