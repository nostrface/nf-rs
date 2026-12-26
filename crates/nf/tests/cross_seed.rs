//! Offline cross-seed tests — parity of apps/cli/src/cross-seed.test.ts.
//! All tests use injected transports, local fixtures and 127.0.0.1 peers;
//! no public relays, trackers, DHT or Hugging Face API are opened.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// Serializes every test in this file: two of them mutate process env
/// (NF_ENGINE, HOME, cache roots) and the engine path reads env vars.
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
                // trailing whitespace/EOF is fine; anything else is a bug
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
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    port
}

/// A store fixture: a real file, a hybrid torrent built over it and a
/// kind-2003 event whose infohash and sha256 tags match. The .torrent is
/// written into the store dir so cross-seed finds it by infohash.
struct Fixture {
    info_hash: String,
    content: Vec<u8>,
    event: Value,
}

fn fixture(store: &Path, name: &str, size: usize) -> Fixture {
    let content: Vec<u8> = (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect();
    let file_path = store.join(name);
    std::fs::write(&file_path, &content).expect("write file");
    let sha = sha256_hex(&content);
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: name.to_string(),
        files: vec![nf_core::hybrid::HybridFileSource {
            path: name.to_string(),
            source: nf_core::hybrid::FileSource::Bytes(content.clone()),
            length: Some(size),
        }],
        piece_length: 16384,
        trackers: vec![],
        url_list: vec![],
        comment: None,
        created_by: None,
        creation_date: nf_core::hybrid::CreationDate::Omit,
        private: false,
        pad_last_file: true,
        sha256: false,
        ..Default::default()
    })
    .expect("create torrent");
    std::fs::write(
        store.join(format!("{}.torrent", torrent.info_hash_v1)),
        &torrent.torrent,
    )
    .expect("write torrent");

    let info_hash = torrent.info_hash_v1.clone();
    let input = nf_core::nip35::ModelPublishInput {
        title: name.into(),
        model_id: format!("org/{}", name),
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
            name: name.into(),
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
        content,
        event: serde_json::to_value(&event).unwrap(),
    }
}

/// Connect to a seeding session and request `length` bytes of file `index`.
/// Retries until the seed listener is up (the session binds during dispatch).
fn leech_piece(port: u16, info_hash_hex: &str, index: u32, begin: u32, length: u32) -> Vec<u8> {
    let info_hash: [u8; 20] = {
        let mut h = [0u8; 20];
        for i in 0..20 {
            h[i] = u8::from_str_radix(&info_hash_hex[i * 2..i * 2 + 2], 16).expect("hex");
        }
        h
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match TcpStream::connect_timeout(
            &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(200),
        ) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect to seed port {port}: {e}"),
        }
    };
    // handshake
    let mut hs = vec![19u8];
    hs.extend_from_slice(b"BitTorrent protocol");
    hs.extend_from_slice(&[0u8; 8]);
    hs.extend_from_slice(&info_hash);
    hs.extend_from_slice(b"-NFLEECH000000000000");
    stream.write_all(&hs).expect("handshake");
    let mut resp = [0u8; 68];
    stream.read_exact(&mut resp).expect("handshake reply");
    // unchoke message [0,0,0,1,1]
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).expect("unchoke len");
    let mut msg = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut msg).expect("unchoke body");
    // request(index, begin, length): [len=13][id=6][index][begin][length]
    let mut req = vec![0u8; 17];
    req[0..4].copy_from_slice(&13u32.to_be_bytes());
    req[4] = 6;
    req[5..9].copy_from_slice(&index.to_be_bytes());
    req[9..13].copy_from_slice(&begin.to_be_bytes());
    req[13..17].copy_from_slice(&length.to_be_bytes());
    stream.write_all(&req).expect("request");
    // read until piece
    loop {
        stream.read_exact(&mut len_buf).expect("msg len");
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).expect("msg body");
        if payload[0] == 7 {
            return payload[9..].to_vec();
        }
    }
}

fn temp_store(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-xseed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

// ---- cross_seed_stages_symlinks_and_seeds_local_peer ----

#[test]
fn cross_seed_stages_symlinks_and_seeds_local_peer() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("stage");
    let staging = temp_store("stage-staging");
    let fx = fixture(&store, "model-a.gguf", 40_000);
    let port = free_port();

    let leecher = {
        let store_content = fx.content.clone();
        let ih = fx.info_hash.clone();
        std::thread::spawn(move || {
            let bytes = leech_piece(port, &ih, 0, 0, 16_384);
            assert_eq!(bytes, store_content[..16_384], "seeded bytes must match");
        })
    };

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--seed-time",
            "1s",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    leecher.join().expect("leecher");
    assert_eq!(code, 0, "cross-seed must exit 0:\n{out}");

    let values = parse_json_stream(&out);
    assert!(values.len() >= 2, "seeding + final lines:\n{out}");
    let seeding = values
        .iter()
        .find(|v| v.get("watchIntervalMs").is_some())
        .expect("seeding line");
    assert_eq!(seeding["ok"], true);
    assert_eq!(seeding["engine"], "webtorrent");
    assert!(seeding["transports"].as_array().unwrap().contains(&json!("tcp")));
    assert_eq!(seeding["seedingCount"], 1);
    assert_eq!(seeding["results"][0]["status"], "seeding");
    let expected_dir = staging.join(&fx.info_hash);
    assert_eq!(
        seeding["results"][0]["stagingDir"],
        json!(expected_dir.to_string_lossy().to_string()),
        "stagingDir must be <stagingRoot>/<infohash>, not literal 'staging'"
    );

    // staged symlink (or Windows hardlink fallback without Developer Mode) points at the original blob
    let link = expected_dir.join("model-a.gguf");
    let meta = std::fs::symlink_metadata(&link).expect("symlink staged");
    assert!(
        meta.file_type().is_symlink() || (cfg!(windows) && meta.file_type().is_file()),
        "staged entry must be a symlink (or hardlink fallback on Windows)"
    );
    assert_eq!(
        std::fs::canonicalize(&link).expect("resolve"),
        std::fs::canonicalize(store.join("model-a.gguf")).expect("resolve target")
    );

    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    assert_eq!(final_line["ok"], true);
    assert_eq!(final_line["seeded"], true);
    assert_eq!(final_line["swarms"], 1);
    assert!(final_line["uploaded"].as_u64().unwrap() >= 16_384);
}

// ---- cross_seed_upload_limit_is_aggregate_bytes_per_sec ----

#[test]
fn cross_seed_upload_limit_is_aggregate_bytes_per_sec() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("limit");
    let staging = temp_store("limit-staging");
    let fx_a = fixture(&store, "model-a.gguf", 40_000);
    let fx_b = fixture(&store, "model-b.gguf", 40_000);
    let port_a = free_port();
    let port_b = port_a.wrapping_add(1);

    let results = std::sync::Arc::new(Mutex::new(Vec::new()));
    let mut leechers = Vec::new();
    for (port, fx) in [(port_a, &fx_a), (port_b, &fx_b)] {
        let results = results.clone();
        let ih = fx.info_hash.clone();
        leechers.push(std::thread::spawn(move || {
            let t0 = Instant::now();
            let bytes = leech_piece(port, &ih, 0, 0, 16_384);
            results
                .lock()
                .unwrap()
                .push((bytes.len(), t0.elapsed().as_secs_f64()));
        }));
    }

    let t = MockTransport::with_models(vec![fx_a.event.clone(), fx_b.event.clone()]);
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--bt-port",
            &port_a.to_string(),
            "--seed-time",
            "1s",
            "--upload-limit",
            "64K",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "cross-seed must exit 0:\n{out}");
    for l in leechers {
        l.join().expect("leecher");
    }

    let observed = results.lock().unwrap();
    assert_eq!(observed.len(), 2, "both swarms served");
    let total_bytes: u64 = observed.iter().map(|(b, _)| *b as u64).sum();
    // aggregate cap: 2 x 16 KiB = 32 KiB at 64 KiB/s must take ~0.5 s.
    // A per-session cap would serve both at ~0.25 s (aggregate 128 KiB/s).
    let max_elapsed = observed.iter().map(|(_, e)| *e).fold(0.0f64, f64::max);
    let rate = total_bytes as f64 / max_elapsed;
    assert!(
        rate <= 65_536.0 * 1.25,
        "aggregate rate {rate:.0} B/s must stay <= 64 KiB/s (elapsed {max_elapsed:.3}s, bytes {total_bytes})"
    );
    assert!(
        max_elapsed >= 0.4,
        "aggregate pacing must delay serving (elapsed {max_elapsed:.3}s)"
    );
}

// ---- cross_seed_dry_run_result_keys_match_reference ----

#[test]
fn cross_seed_dry_run_result_keys_match_reference() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("dryrun");
    let staging = temp_store("dryrun-staging");
    let fx = fixture(&store, "model-c.gguf", 20_000);

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--dry-run",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "dry-run must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    assert_eq!(values.len(), 1, "one dry-run line:\n{out}");
    let v = &values[0];
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["matchedCount"], 1);
    assert_eq!(v["seedingCount"], 0);

    // scan.rootsScanned is a [{kind,dir}] array
    let roots = v["scan"]["rootsScanned"].as_array().expect("rootsScanned array");
    assert!(!roots.is_empty());
    for r in roots {
        assert!(r["kind"].is_string());
        assert!(r["dir"].is_string());
    }

    let r = &v["results"][0];
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "eventId",
            "fileCount",
            "infoHash",
            "infoHashV2",
            "modelId",
            "sources",
            "status",
            "totalSize",
            "type"
        ],
        "dry-run result keys must match the reference CrossSeedMatchResult"
    );
    assert_eq!(r["status"], "would-seed");
    assert_eq!(r["modelId"], "org/model-c.gguf");
    assert_eq!(r["infoHash"], fx.info_hash);
    assert_eq!(r["type"], "model");
    assert_eq!(r["fileCount"], 1);
    assert!(r["sources"].as_array().unwrap().contains(&json!("custom")));
}

// ---- cross_seed_watch_adopted_emits_line ----

#[test]
fn cross_seed_watch_adopted_emits_line() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("watch");
    let staging = temp_store("watch-staging");
    let port = free_port();

    // build the fixture but delay the file: the initial scan must miss it
    let fx = {
        let content: Vec<u8> = (0..20_000).map(|i| ((i * 7 + 13) % 251) as u8).collect();
        let sha = sha256_hex(&content);
        let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
            name: "model-w.gguf".to_string(),
            files: vec![nf_core::hybrid::HybridFileSource {
                path: "model-w.gguf".to_string(),
                source: nf_core::hybrid::FileSource::Bytes(content.clone()),
                length: Some(content.len()),
            }],
            piece_length: 16384,
            trackers: vec![],
            url_list: vec![],
            comment: None,
            created_by: None,
            creation_date: nf_core::hybrid::CreationDate::Omit,
            private: false,
            pad_last_file: true,
            sha256: false,
            ..Default::default()
        })
        .expect("torrent");
        let info_hash = torrent.info_hash_v1.clone();
        let input = nf_core::nip35::ModelPublishInput {
            title: "model-w.gguf".into(),
            model_id: "org/model-w.gguf".into(),
            info_hash_hex: torrent.info_hash_v1,
            info_hash_v2_hex: Some(torrent.info_hash_v2),
            model_type: Some(nf_core::nip35::ModelType::Model),
            revision: None,
            upstream: None,
            license: None,
            architecture: None,
            quantization: None,
            params: None,
            formats: vec!["gguf".into()],
            total_size: Some(content.len() as u64),
            files: vec![nf_core::nip35::ModelFile {
                name: "model-w.gguf".into(),
                size: content.len() as u64,
                sha256: Some(sha),
                pieces_root: None,
            }],
            trackers: vec![],
            web_seeds: vec![],
            flat_web_seeds: vec![],
            ipfs_cids: vec![],
            categories: vec!["openface".into()],
            description: None,
            seeders: None,
            leechers: None,
            created_at: Some(1700000000),
        };
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
        let ev = serde_json::to_value(&event).unwrap();
        let torrent_bytes = torrent.torrent.clone();
        let store_for_thread = store.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            std::fs::write(store_for_thread.join("model-w.gguf"), &content).expect("write file");
            std::fs::write(
                store_for_thread.join(format!("{}.torrent", info_hash)),
                &torrent_bytes,
            )
            .expect("write torrent");
        });
        ev
    };

    let t = MockTransport::with_models(vec![fx]);
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--watch",
            "200ms",
            "--seed-time",
            "1200ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "watch run must exit 0:\n{out}");

    let values = parse_json_stream(&out);
    let adopted = values
        .iter()
        .find(|v| v.get("event").and_then(|e| e.as_str()) == Some("watch-adopted"))
        .expect("watch-adopted line");
    assert_eq!(adopted["ok"], true);
    assert_eq!(adopted["added"], 1);
    assert_eq!(adopted["seedingCount"], 1);
    assert_eq!(adopted["results"][0]["status"], "seeding");

    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    assert_eq!(final_line["ok"], true);
    assert_eq!(final_line["seeded"], true);
    assert_eq!(final_line["swarms"], 1);
}

// ---- cross_seed_engine_none_exit_1 ----

#[test]
fn cross_seed_engine_none_exit_1() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("engine-none");
    let staging = temp_store("engine-none-staging");
    let fx = fixture(&store, "model-e.gguf", 20_000);

    std::env::set_var("NF_ENGINE", "none");
    let result = (|| {
        let t = MockTransport::with_models(vec![fx.event.clone()]);
        run(
            &[
                "cross-seed",
                "--dir",
                store.to_str().unwrap(),
                "--staging-dir",
                staging.to_str().unwrap(),
                "--relay",
                "ws://127.0.0.1:9",
            ],
            &t,
        )
    })();
    let _ = std::env::remove_var("NF_ENGINE");

    let (code, out) = result;
    assert_eq!(code, 1, "NF_ENGINE=none must exit 1:\n{out}");
    let values = parse_json_stream(&out);
    assert_eq!(values.len(), 1);
    let v = &values[0];
    assert_eq!(v["ok"], false);
    let err = v["error"].as_str().expect("error");
    assert!(
        err.contains("torrent engine unavailable") && err.contains("disabled by NF_ENGINE=none"),
        "unexpected error: {err}"
    );
    assert!(v.get("scan").is_some(), "error shape keeps scan");
    assert!(v["results"].is_array(), "error shape keeps results");
}

// ---- cross_seed_engine_none_uppercase_exit_1 ----

#[test]
fn cross_seed_engine_none_uppercase_exit_1() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("engine-none-upper");
    let staging = temp_store("engine-none-upper-staging");
    let fx = fixture(&store, "model-e.gguf", 20_000);

    // apps/cli/src/engine/index.ts:31 lowercases the env value, so "NONE"
    // must disable the engine exactly like "none".
    std::env::set_var("NF_ENGINE", "NONE");
    let result = (|| {
        let t = MockTransport::with_models(vec![fx.event.clone()]);
        run(
            &[
                "cross-seed",
                "--dir",
                store.to_str().unwrap(),
                "--staging-dir",
                staging.to_str().unwrap(),
                "--relay",
                "ws://127.0.0.1:9",
            ],
            &t,
        )
    })();
    let _ = std::env::remove_var("NF_ENGINE");

    let (code, out) = result;
    assert_eq!(code, 1, "NF_ENGINE=NONE must exit 1:\n{out}");
    let values = parse_json_stream(&out);
    assert_eq!(values.len(), 1);
    let v = &values[0];
    assert_eq!(v["ok"], false);
    let err = v["error"].as_str().expect("error");
    assert_eq!(
        err, "torrent engine unavailable: disabled by NF_ENGINE=none (or OW_ENGINE=none)",
        "unexpected error: {err}"
    );
    assert!(v.get("scan").is_some(), "error shape keeps scan");
    assert!(v["results"].is_array(), "error shape keeps results");
}

// ---- cross_seed_no_stores_json_keys ----

#[test]
fn cross_seed_no_stores_json_keys() {
    let _guard = ENV_LOCK.lock().unwrap();
    let empty = temp_store("empty");

    // point every discovery root at an empty/nonexistent location
    std::env::set_var("HOME", empty.to_str().unwrap());
    std::env::set_var("XDG_CACHE_HOME", empty.join("cache").to_str().unwrap());
    std::env::set_var("XDG_DATA_HOME", empty.join("data").to_str().unwrap());
    std::env::set_var("HF_HUB_CACHE", empty.join("no-hf").to_str().unwrap());
    std::env::set_var("OLLAMA_MODELS", empty.join("no-ollama").to_str().unwrap());
    std::env::set_var("MODELSCOPE_CACHE", empty.join("no-ms").to_str().unwrap());

    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(&["cross-seed", "--relay", "ws://127.0.0.1:9"], &t);
    assert_eq!(code, 0, "no stores must exit 0:\n{out}");

    let values = parse_json_stream(&out);
    assert_eq!(values.len(), 1);
    let v = &values[0];
    assert_eq!(v["ok"], true);
    assert_eq!(v["rootsScanned"], json!([]), "rootsScanned must be an array");
    assert_eq!(v["matchedCount"], 0);
    assert_eq!(v["seedingCount"], 0);
    assert_eq!(v["results"], json!([]));
    assert_eq!(
        v["message"],
        json!("no local model stores found; pass --dir <path> to scan custom folders")
    );
}

#[test]
fn cross_seed_rebuilds_packing_v11_without_existing_torrent_and_caches() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("packing-v11-store");
    let staging = temp_store("packing-v11-staging");

    let weights: Vec<u8> = (0..300_000).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let cfg: Vec<u8> = b"{\"arch\":\"llama\"}\n".to_vec();
    std::fs::write(store.join("model.safetensors"), &weights).unwrap();
    std::fs::write(store.join("config.json"), &cfg).unwrap();

    let rev = "abcdef1234567890abcdef1234567890abcdef12";
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: format!("org--demo@{}", &rev[..12]),
        piece_length: nf_core::hybrid::pirate_face_piece_length((weights.len() + cfg.len()) as u64),
        pad_last_file: true,
        pad_style: nf_core::hybrid::PadStyle::Indexed,
        creation_date: nf_core::hybrid::CreationDate::Omit,
        files: vec![
            nf_core::hybrid::HybridFileSource {
                path: "model.safetensors".into(),
                source: nf_core::hybrid::FileSource::Bytes(weights.clone()),
                length: Some(weights.len()),
            },
            nf_core::hybrid::HybridFileSource {
                path: "config.json".into(),
                source: nf_core::hybrid::FileSource::Bytes(cfg.clone()),
                length: Some(cfg.len()),
            },
        ],
        ..Default::default()
    })
    .unwrap();
    // Intentionally DO NOT write any .torrent file into `store`!
    let mut sk = [0u8; 32];
    sk[31] = 7;
    let ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "org/demo".into(),
            model_id: "org/demo".into(),
            info_hash_hex: torrent.info_hash_v1.clone(),
            info_hash_v2_hex: Some(torrent.info_hash_v2.clone()),
            model_type: Some(nf_core::nip35::ModelType::Model),
            revision: Some(rev.into()),
            upstream: None,
            license: Some("apache-2.0".into()),
            architecture: None,
            quantization: None,
            params: None,
            formats: vec!["safetensors".into()],
            total_size: Some((weights.len() + cfg.len()) as u64),
            files: vec![
                nf_core::nip35::ModelFile {
                    name: "model.safetensors".into(),
                    size: weights.len() as u64,
                    sha256: Some(sha256_hex(&weights)),
                    pieces_root: None,
                },
                nf_core::nip35::ModelFile {
                    name: "config.json".into(),
                    size: cfg.len() as u64,
                    sha256: Some(sha256_hex(&cfg)),
                    pieces_root: None,
                },
            ],
            trackers: vec![],
            web_seeds: vec![],
            flat_web_seeds: vec![],
            ipfs_cids: vec![],
            categories: vec!["pirateface".into()],
            description: Some("packing v1.1 test".into()),
            seeders: None,
            leechers: None,
            created_at: Some(1700000000),
        },
        &sk,
    )
    .expect("event");

    let ev_val = serde_json::to_value(&ev).unwrap();
    let transport = MockTransport::with_models(vec![ev_val]);
    let port = free_port();
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--relay",
            "ws://127.0.0.1:9",
            "--no-dht",
            "--torrent-port",
            &port.to_string(),
            "--seed-time",
            "150ms",
        ],
        &transport,
    );
    assert_eq!(code, 0, "cross-seed Packing v1.1 rebuild failed:\n{out}");
    let values = parse_json_stream(&out);
    assert!(values[0]["seedingCount"].as_u64().unwrap_or(0) == 1, "expected 1 seeded swarm:\n{out}");
    let cached = staging
        .join(&torrent.info_hash_v1)
        .join(format!("{}.torrent", torrent.info_hash_v1));
    assert!(cached.exists(), "expected cached torrent at {}", cached.display());
}

#[test]
fn cross_seed_second_run_replaces_existing_regular_file_from_hardlink_fallback() {
    let _guard = ENV_LOCK.lock().unwrap();
    let store = temp_store("hardlink-second-run");
    let staging = temp_store("hardlink-second-run-staging");
    let fx = fixture(&store, "model-hl.gguf", 20_000);

    // Pre-populate `<staging>/<infohash>/model-hl.gguf` as a regular file (simulating
    // a first run on Windows without Developer Mode using `std::fs::hard_link`).
    let pre_staged_dir = staging.join(&fx.info_hash);
    std::fs::create_dir_all(&pre_staged_dir).unwrap();
    std::fs::hard_link(
        store.join("model-hl.gguf"),
        pre_staged_dir.join("model-hl.gguf"),
    )
    .unwrap();

    let port = free_port();
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--seed-time",
            "150ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "second cross-seed run must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    assert_eq!(values[0]["seedingCount"], 1, "must seed cleanly on second run:\n{out}");
    assert_eq!(values[0]["results"][0]["status"], "seeding");
}

