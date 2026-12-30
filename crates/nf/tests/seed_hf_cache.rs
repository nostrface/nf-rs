//! Offline seed-hf-cache tests — parity of apps/cli/src/seed-hf-cache.ts.
//! All tests use injected transports, local fixtures and 127.0.0.1 peers;
//! no public relays, trackers, DHT or Hugging Face API are opened.

use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::sync::Mutex;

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
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    port
}

fn temp_store(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-seedhf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// A cache fixture: models--org--<name>/refs/main + snapshots/<rev>/<name>.gguf,
/// plus a kind-2003 event whose infohash/sha256 match the snapshot files.
struct CacheFixture {
    cache_dir: PathBuf,
    event: Value,
}

fn cache_fixture(name: &str, revision: &str, size: usize) -> CacheFixture {
    let cache_dir = temp_store(&format!("cache-{name}"));
    let repo = cache_dir.join(format!("models--org--{name}"));
    let snap_dir = repo.join("snapshots").join(revision);
    std::fs::create_dir_all(&snap_dir).expect("snap dir");
    std::fs::create_dir_all(repo.join("refs")).expect("refs");
    std::fs::write(repo.join("refs").join("main"), revision).expect("refs/main");

    let file_name = format!("{name}.gguf");
    let content: Vec<u8> = (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect();
    std::fs::write(snap_dir.join(&file_name), &content).expect("write file");
    let sha = sha256_hex(&content);

    // torrent name = tail (name), file = <name>.gguf → multi-file layout
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: name.to_string(),
        files: vec![nf_core::hybrid::HybridFileSource {
            path: file_name.clone(),
            source: nf_core::hybrid::FileSource::Bytes(content.clone()),
            length: Some(size),
        }],
        piece_length: 256 * 1024,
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

    let input = nf_core::nip35::ModelPublishInput {
        title: name.into(),
        model_id: format!("org/{name}"),
        info_hash_hex: torrent.info_hash_v1,
        info_hash_v2_hex: Some(torrent.info_hash_v2),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: Some(revision.into()),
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
    CacheFixture {
        cache_dir,
        event: serde_json::to_value(&event).unwrap(),
    }
}

// ---- seed_hf_cache_scan_results_keys_match_reference ----

#[test]
fn seed_hf_cache_scan_results_keys_match_reference() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("alpha", "rev123", 40_000);
    // empty transport → no events → unindexed
    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--dry-run",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    assert_eq!(values.len(), 1, "single final line:\n{out}");
    let v = &values[0];
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["scanned"], 1);
    assert_eq!(v["seedingCount"], 0);
    let r = &v["results"][0];
    for key in [
        "modelId", "type", "revision", "snapshotDir", "totalSize", "fileCount", "status", "reason",
    ] {
        assert!(r.get(key).is_some(), "result missing key {key}:\n{out}");
    }
    assert_eq!(r["modelId"], "org/alpha");
    assert_eq!(r["type"], "model");
    assert_eq!(r["revision"], "rev123");
    assert_eq!(r["status"], "unindexed");
}

// ---- seed_hf_cache_would_seed_and_would_publish_dry_run ----

#[test]
fn seed_hf_cache_would_seed_and_would_publish_dry_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("beta", "rev456", 40_000);
    // add a second repo with no event → would-publish
    let other = fx.cache_dir.join("models--org--gamma");
    std::fs::create_dir_all(other.join("snapshots").join("rev789")).expect("other snap");
    std::fs::create_dir_all(other.join("refs")).expect("other refs");
    std::fs::write(other.join("refs").join("main"), "rev789").expect("other refs/main");
    std::fs::write(other.join("snapshots").join("rev789").join("gamma.gguf"), b"xyz").expect("other file");

    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--publish",
            "--dry-run",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    let v = &values[0];
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["scanned"], 2);
    let statuses: Vec<&str> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    assert!(statuses.contains(&"would-seed"), "would-seed expected:\n{out}");
    assert!(statuses.contains(&"would-publish"), "would-publish expected:\n{out}");
}

// ---- seed_hf_cache_publish_requires_nsec ----

#[test]
fn seed_hf_cache_publish_requires_nsec() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("NF_NSEC");
    std::env::remove_var("OW_NSEC");
    std::env::set_var("NF_NO_SAVED_KEY", "1");
    let fx = cache_fixture("delta", "revAAA", 40_000);
    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--publish",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    std::env::remove_var("NF_NO_SAVED_KEY");
    assert_eq!(code, 1, "publish without nsec must exit 1:\n{out}");
    assert!(
        out.contains("seed-hf-cache: --publish requires --nsec"),
        "publish-nsec error expected:\n{out}"
    );
}

// ---- seed_hf_cache_unindexed_status_without_publish ----

#[test]
fn seed_hf_cache_unindexed_status_without_publish() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("epsilon", "revBBB", 40_000);
    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    let v = &values[0];
    assert_eq!(v["ok"], true);
    assert_eq!(v["seedingCount"], 0);
    assert_eq!(v["results"][0]["status"], "unindexed");
}

// ---- seed_hf_cache_seeds_matched_snapshot_emits_seeded_line ----

#[test]
fn seed_hf_cache_seeds_matched_snapshot_emits_seeded_line() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("zeta", "revCCC", 40_000);
    let port = free_port();
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    // This test reaches the seed poll loop; bound it with the same
    // NF_SEED_MAX_MS hook the poll-loop test uses so the run terminates
    // deterministically offline instead of seeding until an external stop.
    std::env::set_var("NF_SEED_MAX_MS", "200");
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    std::env::remove_var("NF_SEED_MAX_MS");
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    assert!(values.len() >= 2, "seeding + final lines:\n{out}");
    let seeding = values
        .iter()
        .find(|v| v.get("seedingCount").is_some() && v.get("results").is_some())
        .expect("seeding line");
    assert_eq!(seeding["ok"], true);
    assert_eq!(seeding["seedingCount"], 1);
    assert_eq!(seeding["engine"], "webtorrent");
    assert_eq!(seeding["results"][0]["status"], "seeding");
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    assert_eq!(final_line["ok"], true);
    assert_eq!(final_line["seeded"], true);
    assert_eq!(final_line["swarms"], 1);
}

// ---- seed_hf_cache_engine_none_exit_1 ----

#[test]
fn seed_hf_cache_engine_none_exit_1() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("eta", "revDDD", 40_000);
    std::env::set_var("NF_ENGINE", "none");
    // Defensive bound: the engine-none path exits before the poll loop, but
    // keep NF_SEED_MAX_MS set so this test can never hang if that ordering
    // ever changes.
    std::env::set_var("NF_SEED_MAX_MS", "200");
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    let result = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("NF_SEED_MAX_MS");
    let (code, out) = result;
    assert_eq!(code, 1, "engine-none seed-hf-cache must exit 1:\n{out}");
    assert!(
        out.contains("torrent engine unavailable"),
        "engine-unavailable error expected:\n{out}"
    );
}

// ---- seed_hf_cache poll loop (seed policy) ----

// (facts 8107 / 8129-4) `nf seed-hf-cache` used to stop immediately when
// neither --seed-ratio nor --seed-time was given; it now runs the bounded 50ms
// poll loop from seed-hf-cache.ts:568-600. cli.rs does not pass a SeedPolicy
// yet, so the deadline comes from the same NF_SEED_MAX_MS hook `nf seed` uses
// (set below) and the ratio bound stays inactive — this is the hook the offline
// seeding.rs suite uses, so the run terminates deterministically instead of
// waiting for a signal.
#[test]
fn seed_hf_cache_poll_loop_keeps_seeding_past_one_interval_and_emits_key_set() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("poll", "revEEE", 64);
    let port = free_port();
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    // The tiny time bound stands in for the (still-unwired) --seed-time: the
    // loop must stay alive across several 50ms poll ticks instead of the the
    // old immediate stop.
    std::env::set_var("NF_SEED_MAX_MS", "200");
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    std::env::remove_var("NF_SEED_MAX_MS");
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    // Exact final key set, unchanged from before the fix (seed-hf-cache.ts:602-611).
    let mut keys: Vec<&str> = final_line
        .as_object()
        .expect("final line must be a JSON object")
        .keys()
        .map(|k| k.as_str())
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["ms", "ok", "seeded", "swarms", "uploaded"],
        "final key set must be exactly {{ok,seeded,swarms,uploaded,ms}}: {final_line}"
    );
    // With neither --seed-ratio nor --seed-time reaching the loop, seeding
    // continues past a single 50ms poll interval, bounded by NF_SEED_MAX_MS=200.
    assert!(
        final_line["ms"].as_u64().unwrap_or(0) >= 100,
        "must keep seeding past one poll interval, got ms={}: {final_line}",
        final_line["ms"]
    );
}
// ---- seed-hf-cache seed policy wiring (--seed-ratio / --seed-time) ----

// (spec seed-hf-cache-policy-spec.md §4.1) `--seed-time` must reach the poll
// loop as a real time bound: with the policy bound set, the loop exits at the
// policy bound even when the NF_SEED_MAX_MS env hook is also present, and the
// final JSON keeps the exact key set {ok,seeded,swarms,uploaded,ms}.
#[test]
fn seed_hf_cache_seed_time_bounds_poll_loop() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = cache_fixture("policy-time", "revFFF", 40_000);
    let port = free_port();
    let t = MockTransport::with_models(vec![fx.event.clone()]);
    // Poison the env hook: if the policy time bound were ignored, the loop
    // would end at ~100ms instead of ~1000ms.
    std::env::set_var("NF_SEED_MAX_MS", "100");
    let (code, out) = run(
        &[
            "seed-hf-cache",
            fx.cache_dir.to_str().unwrap(),
            "--bt-port",
            &port.to_string(),
            "--relay",
            "ws://127.0.0.1:9",
            "--seed-time",
            "1s",
        ],
        &t,
    );
    std::env::remove_var("NF_SEED_MAX_MS");
    assert_eq!(code, 0, "seed-hf-cache must exit 0:\n{out}");
    let values = parse_json_stream(&out);
    let final_line = values
        .iter()
        .find(|v| v.get("seeded").is_some())
        .expect("final line");
    let mut keys: Vec<&str> = final_line
        .as_object()
        .expect("final line must be a JSON object")
        .keys()
        .map(|k| k.as_str())
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["ms", "ok", "seeded", "swarms", "uploaded"],
        "final key set must be exactly {{ok,seeded,swarms,uploaded,ms}}: {final_line}"
    );
    assert_eq!(final_line["seeded"], true);
    assert_eq!(final_line["swarms"], 1);
    let ms = final_line["ms"].as_u64().expect("ms");
    assert!(
        ms >= 900 && ms < 5000,
        "--seed-time 1s bound must terminate the loop around 1s (policy bound, not NF_SEED_MAX_MS), got ms={ms}: {final_line}"
    );
}

// (spec seed-hf-cache-policy-spec.md §4.2) --seed-ratio with a non-numeric
// value must fail with the reference error and exit 1.
#[test]
fn seed_hf_cache_seed_ratio_invalid_exits_nonzero() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            "/nonexistent-cache-dir-for-flag-test",
            "--relay",
            "ws://127.0.0.1:9",
            "--seed-ratio",
            "nope",
        ],
        &t,
    );
    assert_eq!(code, 1, "invalid --seed-ratio must exit 1:\n{out}");
    assert!(
        out.contains("--seed-ratio must be a positive number"),
        "reference --seed-ratio error expected:\n{out}"
    );
}

// (spec seed-hf-cache-policy-spec.md §4.3) bare `--seed-time true` must fail
// with the reference "needs a value" error and exit 1.
#[test]
fn seed_hf_cache_seed_time_bare_true_exits_nonzero() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = MockTransport::with_models(vec![]);
    let (code, out) = run(
        &[
            "seed-hf-cache",
            "/nonexistent-cache-dir-for-flag-test",
            "--relay",
            "ws://127.0.0.1:9",
            "--seed-time",
            "true",
        ],
        &t,
    );
    assert_eq!(code, 1, "bare --seed-time must exit 1:\n{out}");
    assert!(
        out.contains("--seed-time needs a value (e.g. 30s, 15m, 1h)"),
        "reference --seed-time error expected:\n{out}"
    );
}

#[test]
fn seed_hf_cache_follows_blob_symlinks_normalizes_posix_paths_and_skips_os_junk() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cache_dir = temp_store("symlink-blobs");
    let repo = cache_dir.join("models--org--symlinked");
    let blobs_dir = repo.join("blobs");
    let snap_dir = repo.join("snapshots").join("revSYM");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    std::fs::create_dir_all(snap_dir.join("sub")).unwrap();
    std::fs::create_dir_all(repo.join("refs")).unwrap();
    std::fs::write(repo.join("refs").join("main"), "revSYM").unwrap();

    let weights = b"symlinked-hf-blob-weights-payload";
    let blob_sha = sha256_hex(weights);
    let blob_path = blobs_dir.join(&blob_sha);
    std::fs::write(&blob_path, weights).unwrap();

    let snap_link = snap_dir.join("sub").join("model.safetensors");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&blob_path, &snap_link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&blob_path, &snap_link)
        .or_else(|_| std::fs::hard_link(&blob_path, &snap_link))
        .unwrap();

    // Write Windows/macOS OS junk files that must be excluded + .gitattributes which is preserved
    std::fs::write(snap_dir.join("Desktop.ini"), b"[.ShellClassInfo]\r\n").unwrap();
    std::fs::write(snap_dir.join("sub").join("Thumbs.db"), b"junk").unwrap();
    std::fs::write(snap_dir.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(snap_dir.join(".gitattributes"), b"*.safetensors filter=lfs\n").unwrap();

    let walked = nf::seed_hf_cache::walk_snapshot_files(&snap_dir);
    assert_eq!(
        walked,
        vec![
            (".gitattributes".to_string(), 25),
            ("sub/model.safetensors".to_string(), weights.len() as u64),
        ],
        "must follow blob symlink, emit POSIX '/' path, preserve .gitattributes, and exclude Desktop.ini / Thumbs.db / .DS_Store"
    );
}
