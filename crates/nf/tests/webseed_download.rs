//! Offline web-seed download tests — parity of apps/cli/src/download.ts
//! (goal #7859 web-seed half):
//!   * flat / BEP-19 web seed URL semantics (webSeedFileUrls)
//!   * `.part` resume via HTTP Range/206
//!   * per-file SHA-256 checked before the final rename (tampered bytes never
//!     land on the destination path)
//!   * NF_ENGINE=none / OW_ENGINE=none use web seeds only and never open a
//!     BitTorrent, DHT or tracker socket.
//!
//! All tests are offline: the relay is an injected mock transport and the
//! web seed is a local HTTP server bound to 127.0.0.1. No public relays,
//! trackers, DHT or Hugging Face are contacted.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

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

/// Build a valid signed kind-2003 event with the given files and web seeds.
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
        "nf-webseed-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

/// Minimal local HTTP server bound to 127.0.0.1:0 with Range support.
/// Records every request as (path, range-header) so tests can assert that
/// only the expected web-seed GETs happened (no tracker/DHT/BitTorrent traffic).
struct TestServer {
    base: String,
    routes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    log: Arc<Mutex<Vec<(String, Option<String>)>>>,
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
                let _ = std::thread::spawn(move || {
                    let _ = serve_conn(&mut stream, &routes, &log);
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

fn serve_conn(
    stream: &mut TcpStream,
    routes: &Mutex<HashMap<String, Vec<u8>>>,
    log: &Mutex<Vec<(String, Option<String>)>>,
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
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("");
    let mut range: Option<String> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range = Some(v.trim().to_string());
            }
        }
    }
    log.lock().unwrap().push((path.to_string(), range.clone()));

    let decoded = pct_decode(path);
    let bytes = routes.lock().unwrap().get(&decoded).cloned();
    let Some(bytes) = bytes else {
        stream.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")?;
        return Ok(());
    };
    // Range/206 resume & bounded parallel chunks (bytes=start- or bytes=start-end)
    if let Some(r) = range {
        if let Some(spec) = r.strip_prefix("bytes=") {
            let mut parts = spec.splitn(2, '-');
            if let Ok(start) = parts.next().unwrap_or("").parse::<usize>() {
                let end_part = parts.next().unwrap_or("").trim();
                let end = if end_part.is_empty() {
                    bytes.len().saturating_sub(1)
                } else {
                    end_part
                        .parse::<usize>()
                        .unwrap_or(bytes.len().saturating_sub(1))
                        .min(bytes.len().saturating_sub(1))
                };
                if start <= end && start < bytes.len() {
                    let slice = &bytes[start..=end];
                    stream.write_all(
                        format!(
                            "HTTP/1.0 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\n\r\n",
                            slice.len(),
                            start,
                            end,
                            bytes.len()
                        )
                        .as_bytes(),
                    )?;
                    stream.write_all(slice)?;
                    return Ok(());
                }
            }
        }
    }
    stream.write_all(
        format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len()).as_bytes(),
    )?;
    stream.write_all(&bytes)?;
    Ok(())
}

// ---- URL semantics: flat vs BEP-19 (webSeedFileUrls parity) ----

#[test]
fn web_seed_file_urls_bep19_and_flat() {
    let flat = nf_core::nip35::WebSeed {
        url: "http://127.0.0.1:8080/resolve/main/".into(),
        flat: true,
    };
    // flat seed: base + path only, even when a torrent name is known
    assert_eq!(
        nf::download::web_seed_file_urls(&flat, "a b.gguf", Some("My Model")),
        vec!["http://127.0.0.1:8080/resolve/main/a%20b.gguf"]
    );

    // BEP-19 seed with trailing slash + known torrent name: legacy URL
    // first, then base + <torrentName>/path
    let bep19 = nf_core::nip35::WebSeed {
        url: "http://127.0.0.1:8080/seed/".into(),
        flat: false,
    };
    assert_eq!(
        nf::download::web_seed_file_urls(&bep19, "sub/notes.txt", Some("My Model")),
        vec![
            "http://127.0.0.1:8080/seed/sub/notes.txt",
            "http://127.0.0.1:8080/seed/My%20Model/sub/notes.txt",
        ]
    );

    // BEP-19 without trailing slash: no torrent-name candidate
    let bep19_noslash = nf_core::nip35::WebSeed {
        url: "http://127.0.0.1:8080/seed".into(),
        flat: false,
    };
    assert_eq!(
        nf::download::web_seed_file_urls(&bep19_noslash, "notes.txt", Some("T")),
        vec!["http://127.0.0.1:8080/seed/notes.txt"]
    );
}

// ---- flat web seed end-to-end download, NF_ENGINE=none ----

#[test]
fn download_flat_webseed_verified_offline() {
    std::env::set_var("NF_ENGINE", "none");
    let content_a: Vec<u8> = b"model bytes ".iter().cycle().take(1000).copied().collect();
    let content_b = b"notes!\n".to_vec();
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/model.gguf".into(), content_a.clone());
    server
        .routes
        .lock()
        .unwrap()
        .insert("/sub/notes.txt".into(), content_b.clone());

    let dir = unique_temp("flat");
    let ev = make_event(
        "org/model",
        vec![("model.gguf", content_a.clone()), ("sub/notes.txt", content_b.clone())],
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
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true, "{out}");
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for r in results {
        assert_eq!(r["status"], "verified", "{out}");
    }
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content_a);
    assert_eq!(std::fs::read(dir.join("sub/notes.txt")).unwrap(), content_b);
    assert!(!dir.join("model.gguf.part").exists(), "verified file must be renamed off .part");
}

// ---- .part resume via HTTP Range/206 ----

#[test]
fn download_part_resume_uses_http_range() {
    std::env::set_var("NF_ENGINE", "none");
    let content: Vec<u8> = (0..200u32).map(|i| (i * 7 % 251) as u8).collect();
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/model.gguf".into(), content.clone());

    let dir = unique_temp("resume");
    // pre-existing partial download: first 40 bytes of the file
    std::fs::write(dir.join("model.gguf.part"), &content[..40]).unwrap();

    let ev = make_event(
        "org/model",
        vec![("model.gguf", content.clone())],
        vec![server.base.clone()], // BEP-19 seed, no trailing slash → base+path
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
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["results"][0]["status"], "verified", "{out}");
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), content);
    assert!(!dir.join("model.gguf.part").exists());
    // The server must have received a Range request for the existing prefix —
    // this fails on the old no-resume path.
    let log = server.log.lock().unwrap();
    assert!(
        log.iter()
            .any(|(path, range)| path == "/model.gguf"
                && range.as_deref() == Some("bytes=40-")),
        "expected Range resume request, got {log:?}"
    );
}

// ---- sha256 checked before rename: tampered bytes never reach dest ----

#[test]
fn download_tampered_sha256_blocks_rename() {
    std::env::set_var("NF_ENGINE", "none");
    let good: Vec<u8> = b"good bytes ".iter().cycle().take(500).copied().collect();
    let intended_bad: Vec<u8> = b"intended bad bytes".to_vec();
    let served_bad: Vec<u8> = b"corrupted bytes!!".to_vec(); // wrong length + wrong sha256
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/good.gguf".into(), good.clone());
    server
        .routes
        .lock()
        .unwrap()
        .insert("/bad.gguf".into(), served_bad.clone());

    let dir = unique_temp("tampered");
    let ev = make_event(
        "org/model",
        vec![("good.gguf", good.clone()), ("bad.gguf", intended_bad.clone())],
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
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 1, "tampered file must fail the download: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    let results = v["results"].as_array().unwrap();
    let bad = results.iter().find(|r| r["name"] == "bad.gguf").unwrap();
    assert_eq!(bad["status"], "tampered", "{out}");
    let good_r = results.iter().find(|r| r["name"] == "good.gguf").unwrap();
    assert_eq!(good_r["status"], "verified");
    // The final rename only happens after a verified hash — dest and .part
    // must not exist for the tampered file. Fails on the old write-then-verify
    // path that left corrupted bytes at the destination.
    assert!(!dir.join("bad.gguf").exists(), "tampered bytes must never be renamed to dest");
    assert!(!dir.join("bad.gguf.part").exists(), "unverified .part must be discarded");
    assert!(dir.join("good.gguf").exists());
}

// ---- NF_ENGINE=none / OW_ENGINE=none: web seeds only, no BT sockets ----

#[test]
fn download_engine_none_uses_webseeds_only() {
    let good: Vec<u8> = b"offline payload ".iter().cycle().take(300).copied().collect();
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/model.gguf".into(), good.clone());

    let dir = unique_temp("engine-none");
    // A tracker tag pointing at a closed local UDP port: if the engine tried
    // to talk to a tracker it would fail, and the server log would show
    // non-web-seed traffic.
    let ev = make_event(
        "org/model",
        vec![("model.gguf", good.clone())],
        vec![server.base.clone()],
        vec![],
        vec!["udp://127.0.0.1:9".into()],
    );
    let t = MockTransport::with_models(vec![ev]);

    std::env::set_var("NF_ENGINE", "none");
    std::env::remove_var("OW_ENGINE");
    let (code, out) = run(
        &[
            "download",
            "org/model",
            "--dir",
            dir.to_str().unwrap(),
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    // engine_err branch (download.rs, NF_ENGINE=none): the no-engine path emits
    // exactly {used:false, error} — apps/cli/src/download.ts:479 parity. The old
    // p2p.engine string key was removed in e391437, so assert the current shape.
    let p2p = v["p2p"].as_object().unwrap();
    let mut keys: Vec<&str> = p2p.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["error", "used"], "p2p key set must be exactly [used, error]: {out}");
    assert_eq!(p2p["used"], false, "{out}");
    assert_eq!(
        p2p["error"].as_str().unwrap_or(""),
        "disabled by NF_ENGINE=none (or OW_ENGINE=none)",
        "{out}"
    );
    assert_eq!(std::fs::read(dir.join("model.gguf")).unwrap(), good);

    // OW_ENGINE=none behaves the same
    std::env::remove_var("NF_ENGINE");
    std::env::set_var("OW_ENGINE", "none");
    let opts = nf::util::EngineOptions::default();
    let err = nf::engine::load_engine(&opts).expect_err("OW_ENGINE=none must disable the engine");
    assert!(err.contains("disabled"), "{err}");
    std::env::remove_var("OW_ENGINE");
    // engine env unset: the peers-first engine loads (web seeds still work)
    let engine = nf::engine::load_engine(&opts).expect("engine loads when NF_ENGINE is unset");
    assert!(!engine.opts.dht);

    // Only the expected web-seed GETs happened — no tracker/DHT/BitTorrent
    // socket traffic beyond them.
    let log = server.log.lock().unwrap();
    assert_eq!(log.len(), 1, "expected exactly one web-seed GET, got {log:?}");
    assert_eq!(log[0].0, "/model.gguf");
}

#[test]
fn download_parallel_range_chunks_and_cleans_bitmap() {
    let _env_guard = PARALLEL_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 512 KiB payload split into 8 x 64 KiB parallel Range chunks across 4 workers
    use sha2::Digest;
    let payload: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 31 + (i >> 7) * 13) & 0xff) as u8)
        .collect();
    let expected = hex::encode(sha2::Sha256::digest(&payload));
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/big.safetensors".into(), payload.clone());

    let dir = std::env::temp_dir().join(format!("nf-parallel-range-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("big.safetensors");
    std::env::set_var("NF_WEBSEED_CONNS", "4");
    std::env::set_var("NF_WEBSEED_CHUNK_BYTES", "65536");
    std::env::set_var("NF_WEBSEED_MIN_PARALLEL_BYTES", "131072");
    std::env::set_var("NF_PROGRESS", "0");

    let res = nf::download::download_file_http_sized(
        &format!("{}/big.safetensors", server.base),
        &dest,
        &expected,
        Some(payload.len() as u64),
    );

    std::env::remove_var("NF_WEBSEED_CONNS");
    std::env::remove_var("NF_WEBSEED_CHUNK_BYTES");
    std::env::remove_var("NF_WEBSEED_MIN_PARALLEL_BYTES");
    std::env::remove_var("NF_PROGRESS");

    let out = res.expect("parallel download must succeed");
    assert!(out.verified, "parallel download must verify SHA-256");
    assert_eq!(out.size, payload.len() as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(!dir.join("big.safetensors.part").exists());
    assert!(!dir.join("big.safetensors.part.chunks").exists());

    // 1 probe (bytes=0-0) + 8 chunk Range requests = 9 requests
    let log = server.log.lock().unwrap();
    assert_eq!(log.len(), 9, "expected 1 probe + 8 range chunks, got {:?}", log.len());
    assert!(log.iter().any(|(_, r)| r.as_deref() == Some("bytes=0-0")));
    assert!(log.iter().any(|(_, r)| r.as_deref() == Some("bytes=65536-131071")));
}

static PARALLEL_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn download_parallel_migrates_legacy_sequential_part() {
    let _env_guard = PARALLEL_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use sha2::Digest;
    const CHUNK: usize = 65536;
    let payload: Vec<u8> = (0..(4 * CHUNK))
        .map(|i| ((i * 29 + (i >> 6) * 7) & 0xff) as u8)
        .collect();
    let expected = hex::encode(sha2::Sha256::digest(&payload));
    let server = TestServer::start();
    server
        .routes
        .lock()
        .unwrap()
        .insert("/legacy.safetensors".into(), payload.clone());

    let dir = std::env::temp_dir().join(format!("nf-parallel-legacy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("legacy.safetensors");
    // Legacy sequential .part with 2.5 chunks already downloaded (no .part.chunks file).
    std::fs::write(dir.join("legacy.safetensors.part"), &payload[..(2 * CHUNK + CHUNK / 2)]).unwrap();

    std::env::set_var("NF_WEBSEED_CONNS", "2");
    std::env::set_var("NF_WEBSEED_CHUNK_BYTES", "65536");
    std::env::set_var("NF_WEBSEED_MIN_PARALLEL_BYTES", "65536");
    std::env::set_var("NF_PROGRESS", "0");

    let res = nf::download::download_file_http_sized(
        &format!("{}/legacy.safetensors", server.base),
        &dest,
        &expected,
        Some(payload.len() as u64),
    );

    std::env::remove_var("NF_WEBSEED_CONNS");
    std::env::remove_var("NF_WEBSEED_CHUNK_BYTES");
    std::env::remove_var("NF_WEBSEED_MIN_PARALLEL_BYTES");
    std::env::remove_var("NF_PROGRESS");

    let out = res.expect("legacy sequential .part migration must succeed");
    assert!(out.verified);
    assert_eq!(out.size, payload.len() as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert!(!dir.join("legacy.safetensors.part").exists());
    assert!(!dir.join("legacy.safetensors.part.chunks").exists());

    // 1 probe (bytes=0-0) + ONLY chunks 2 & 3 = 3 requests (chunks 0 & 1 preserved!)
    let log = server.log.lock().unwrap();
    assert_eq!(log.len(), 3, "expected 1 probe + 2 remaining chunks, got {log:?}");
}