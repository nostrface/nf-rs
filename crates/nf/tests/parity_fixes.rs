//! Offline parity-fix tests (intent 8024) — deltas from fact #8004 items 6/7/9/10:
//! (a) verify ok = allVerified(results) instead of hardcoded true (verify.ts:52);
//! (b) search result hits carry no extra webSeedEntries key (search.ts:53-69);
//! (c) import scrapedPublished = real scraped count (import.ts:705-737);
//! (d) torznab 502 relay-fetch-error branch (torznab.ts:206-215);
//! (e) scrape --publish emits publish{events,accepted,rejected?,skipped,ids}
//!     with kind-2005 swarm-health events (scrape.ts:91-116).
//! All tests use injected transports / local fixtures; no public relays,
//! trackers, DHT or Hugging Face API are opened.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};
use nf::torznab::{handle_api_request, handle_api_request_with, TorznabItem};

/// A transport that returns canned model events and records publishes
/// (copied from tests/cli.rs — the helper is not reachable from a separate
/// integration-test file).
struct MockTransport {
    events: Vec<nf_core::event::Event>,
    publishes: Mutex<Vec<nf_core::event::Event>>,
}

impl MockTransport {
    fn with_models(events: Vec<Value>) -> Self {
        let evs: Vec<nf_core::event::Event> = events
            .iter()
            .map(|v| serde_json::from_value(v.clone()).expect("event json"))
            .collect();
        MockTransport {
            events: evs,
            publishes: Mutex::new(Vec::new()),
        }
    }
    fn empty() -> Self {
        MockTransport { events: vec![], publishes: Mutex::new(vec![]) }
    }
}

impl RelayTransport for MockTransport {
    fn query(&self, _relays: &[String], _timeout_ms: u64, _filter: &Value) -> Result<Vec<nf_core::event::Event>, String> {
        Ok(self.events.clone())
    }
    fn publish(&self, _relays: &[String], _timeout_ms: u64, event: &nf_core::event::Event) -> Result<PublishJson, String> {
        self.publishes.lock().unwrap().push(event.clone());
        Ok(PublishJson {
            accepted: true,
            accepted_by: vec!["mock".into()],
            rejected_by: vec![],
        })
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

/// Test secret key (valid secp256k1 scalar) and its 64-char hex form.
fn test_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[31] = 1; // valid secp256k1 scalar (1)
    secret
}

fn secret_hex() -> String {
    test_secret().iter().map(|b| format!("{b:02x}")).collect()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-parity-fixes-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Build a valid kind-2003 event whose single file has sha256 = sha256(content).
fn make_model_event_with_content(
    model_id: &str,
    content: &[u8],
    seeders: Option<i64>,
) -> Value {
    let sha = nf::util::sha256_hex_bytes(content);
    let input = nf_core::nip35::ModelPublishInput {
        title: "Parity Model".into(),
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
        formats: vec!["gguf".into()],
        total_size: Some(content.len() as u64),
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: content.len() as u64,
            sha256: Some(sha),
            pieces_root: None,
        }],
        trackers: vec![],
        web_seeds: vec!["https://example.com/seed/".into()],
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        categories: vec!["openface".into()],
        description: Some("parity test".into()),
        seeders,
        leechers: None,
        created_at: Some(1_700_000_000),
    };
    let event = nf_core::nip35::create_model_event(&input, &test_secret()).expect("event");
    serde_json::to_value(&event).unwrap()
}

// ---- (a) verify: ok = allVerified(results) (verify.ts:52) ----

fn write_verify_fixture(name: &str, content: &[u8], write_file: bool) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = temp_dir(name);
    let event_file = dir.join("event.json");
    let event = make_model_event_with_content("org/verify-model", content, None);
    std::fs::write(&event_file, serde_json::to_string(&event).unwrap()).unwrap();
    let model_dir = dir.join("files");
    let _ = std::fs::remove_dir_all(&model_dir);
    std::fs::create_dir_all(&model_dir).unwrap();
    if write_file {
        std::fs::write(model_dir.join("model.gguf"), content).unwrap();
    }
    (event_file, model_dir)
}

fn run_verify(event_file: &std::path::Path, model_dir: &std::path::Path) -> (i32, Value) {
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "verify",
            "--event-file",
            event_file.to_string_lossy().as_ref(),
            "--dir",
            model_dir.to_string_lossy().as_ref(),
        ],
        &t,
    );
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    (code, v)
}

#[test]
fn verify_ok_false_when_tampered_exit1() {
    // fact #8004 item 6: ok must be allVerified(results), not hardcoded true
    let (event_file, model_dir) = write_verify_fixture("tamper", b"hello", true);
    // one-byte tamper after the event was written
    std::fs::write(model_dir.join("model.gguf"), b"hellp").unwrap();
    let (code, v) = run_verify(&event_file, &model_dir);
    assert_eq!(code, 1);
    assert_eq!(v["ok"], false, "ok must be allVerified(results), not true");
    assert_eq!(v["summary"]["tampered"], 1);
    assert_eq!(v["summary"]["verified"], 0);
}

#[test]
fn verify_ok_true_when_all_files_verified_exit0() {
    let (event_file, model_dir) = write_verify_fixture("clean", b"hello", true);
    let (code, v) = run_verify(&event_file, &model_dir);
    assert_eq!(code, 0);
    assert_eq!(v["ok"], true);
    assert_eq!(v["summary"]["verified"], 1);
}

#[test]
fn verify_ok_false_when_missing_exit1() {
    let (event_file, model_dir) = write_verify_fixture("missing", b"hello", false);
    let (code, v) = run_verify(&event_file, &model_dir);
    assert_eq!(code, 1);
    assert_eq!(v["ok"], false);
    assert_eq!(v["summary"]["missing"], 1);
}

// ---- (b) search hits carry no webSeedEntries; info keeps it ----

#[test]
fn search_hit_has_no_webseedentries_info_has_it() {
    // fact #8004 item 9: webSeedEntries is extra on search hits (search.ts:53-69)
    // but part of the info output (info.ts spreads the parsed event).
    let event = make_model_event_with_content("org/search-model", b"data", None);
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(
        &["search", "search-model", "--relays", "ws://relay.example"],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    let hit = &v["results"][0];
    assert!(
        hit.get("webSeedEntries").is_none(),
        "search hit must not carry webSeedEntries: {hit}"
    );
    assert!(hit.get("webSeeds").is_some());

    let (code, out) = run(
        &["info", "org/search-model", "--relays", "ws://relay.example"],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["webSeedEntries"].is_array(),
        "info must keep webSeedEntries: {v}"
    );
}

// ---- (c) import: scrapedPublished is the real scraped count ----

fn write_import_catalog(name: &str, repo_id: &str, infohash: &str, seeders: i64) -> std::path::PathBuf {
    let dir = temp_dir(name);
    let catalog = dir.join("catalog.jsonl");
    let line = json!({
        "manifest": {
            "repo_id": repo_id,
            "infohash_v1": infohash,
            "repo_type": "model",
            "files": [{"path": "model.gguf", "size_bytes": 2048}],
            "webseeds": [],
            "trackers": ["udp://tracker.example"],
            "total_size_bytes": 2048,
        },
        "seeder_count": seeders,
    });
    std::fs::write(&catalog, serde_json::to_string(&line).unwrap()).unwrap();
    catalog
}

#[test]
fn import_scrape_publishes_kind2005_and_counts_scraped_published() {
    // fact #8004 item 9 / import.ts:705-737: --scrape publishes swarm-health
    // events for published records and scrapedPublished counts them.
    let catalog = write_import_catalog("import-scrape", "org/model-a", &"d".repeat(40), 7);
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "import",
            "openface",
            "--file",
            catalog.to_string_lossy().as_ref(),
            "--scrape",
            "--nsec",
            secret_hex().as_str(),
            "--relays",
            "ws://relay.example",
        ],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["published"], 1);
    assert_eq!(
        v["scrapedPublished"], 1,
        "scrapedPublished must be the real scraped count, not hardcoded 0"
    );
    let items = v["items"].as_array().unwrap();
    assert_eq!(items[0]["status"], "published");
    assert_eq!(items[0]["scrapedSeeders"], 7);
    // the published kind-2005 swarm-health event landed on the transport
    let publishes = t.publishes.lock().unwrap();
    let health = publishes
        .iter()
        .find(|e| e.kind == 2005)
        .expect("kind-2005 swarm-health event published");
    assert_eq!(health.pubkey.len(), 64);
}

#[test]
fn import_without_scrape_keeps_scraped_published_zero() {
    // control: without --scrape nothing is scraped/published as health
    let catalog = write_import_catalog("import-noscrape", "org/model-b", &"e".repeat(40), 3);
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "import",
            "openface",
            "--file",
            catalog.to_string_lossy().as_ref(),
            "--nsec",
            secret_hex().as_str(),
            "--relays",
            "ws://relay.example",
        ],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["published"], 1);
    assert_eq!(v["scrapedPublished"], 0);
    let publishes = t.publishes.lock().unwrap();
    assert!(publishes.iter().all(|e| e.kind != 2005));
}

// ---- (d) torznab: 502 relay-fetch-error branch ----

fn sample_item() -> TorznabItem {
    TorznabItem {
        title: "Sample Model".into(),
        model_id: "org/sample".into(),
        magnet: "magnet:?xt=urn:btih:aaaa".into(),
        info_hash: "a".repeat(40),
        size: 1024,
        pubdate: "Sun, 01 Jan 2023 00:00:00 GMT".into(),
        categories: vec!["2000".into()],
        license: Some("mit".into()),
        sha256: None,
    }
}

#[test]
fn torznab_502_on_relay_fetch_error_in_json_mode() {
    // fact #8004 item 10 / torznab.ts:206-215: relay fetch error on search
    // in JSON mode → 502 {ok:false,error}
    let (body, status) =
        handle_api_request_with("/api?t=search&q=x", true, || Err("relay fetch error: boom".into()));
    assert_eq!(status, 502);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "relay fetch error: boom");
}

#[test]
fn torznab_relay_fetch_error_xml_returns_empty_rss_200() {
    // XML mode: relay fetch error → 200 with an empty RSS feed (torznab.ts:210-213)
    let (body, status) =
        handle_api_request_with("/api?t=search&q=x", false, || Err("relay fetch error: boom".into()));
    assert_eq!(status, 200);
    assert!(body.starts_with("<?xml"), "body: {body}");
    assert!(body.contains("<rss"), "body: {body}");
    assert!(!body.contains("<item>"), "empty feed must have no items: {body}");
}

#[test]
fn torznab_200_with_items_when_loader_ok() {
    // control: successful fetch → 200 with the filtered items
    let item = sample_item();
    let (body, status) = handle_api_request_with(
        "/api?t=search&q=sample",
        true,
        || Ok(vec![item.clone()]),
    );
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["count"], 1);
    assert_eq!(v["results"][0]["modelId"], "org/sample");
    // pre-loaded variant keeps the same behaviour through the public helper
    let (body2, status2) = handle_api_request("/api?t=search&q=sample", true, &[item]);
    assert_eq!(status2, 200);
    assert_eq!(serde_json::from_str::<Value>(&body2).unwrap()["count"], 1);
}

// ---- (e) scrape --publish: kind-2005 events + publish{events,accepted,...} ----

#[test]
fn scrape_publish_emits_publish_key_with_kind2005() {
    // fact #8004 item 7 / scrape.ts:91-116: --publish signs and publishes
    // kind-2005 swarm-health events and emits publish{events,accepted,skipped,ids}
    let event = make_model_event_with_content("org/publish-model", b"x", Some(3));
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(
        &[
            "scrape",
            "--all",
            "--relays",
            "ws://relay.example",
            "--publish",
            "--nsec",
            secret_hex().as_str(),
        ],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    let publish = v["publish"].as_object().expect("publish key present");
    assert_eq!(publish["events"], 1);
    assert_eq!(publish["accepted"], 1);
    assert_eq!(publish["skipped"], 0);
    assert!(
        publish.get("rejected").is_none(),
        "rejected must be absent when empty: {publish:?}"
    );
    let ids = publish["ids"].as_array().unwrap();
    assert_eq!(ids.len(), 1);
    let publishes = t.publishes.lock().unwrap();
    let health = publishes
        .iter()
        .find(|e| e.kind == 2005)
        .expect("kind-2005 swarm-health event published");
    assert_eq!(health.id, ids[0].as_str().unwrap());
    // seeders tag value carried into the health event
    let seeders_tag = health
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("seeders"))
        .and_then(|t| t.get(1))
        .cloned();
    assert_eq!(seeders_tag.as_deref(), Some("3"));
}

#[test]
fn scrape_publish_without_nsec_exit1() {
    // existing exit-1 behaviour must be kept
    let event = make_model_event_with_content("org/nsec-model", b"x", None);
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(
        &["scrape", "--all", "--relays", "ws://relay.example", "--publish"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("--publish requires --nsec"), "out: {out}");
}

// ---- (f) publish: empty effective relay list → {skipped:true} ----
// (fact #8139 gap 2 / publish.ts:268-271: `let publish = {skipped:true};
// if (input.relays.length > 0) { pool.publish... }`.)
//
// Note: envRelays()/env_relays() fall back to DEFAULT_CLI_RELAYS when the
// env var is UNSET, so the effective relay list can only be empty when
// NF_RELAYS is set but empty (envRelays filters empty parts) — hence the
// test sets NF_RELAYS="" rather than leaving it unset.

#[test]
fn publish_no_relays_emits_skipped() {
    let dir = temp_dir("publish-skip");
    let file = dir.join("model.gguf");
    std::fs::write(&file, vec![0u8; 1024]).unwrap();
    std::env::remove_var("OW_RELAYS");
    std::env::set_var("NF_RELAYS", "");
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            dir.to_string_lossy().as_ref(),
            "--id",
            "acme/x",
            "--nsec",
            secret_hex().as_str(),
            "--no-default-trackers",
        ],
        &t,
    );
    std::env::remove_var("NF_RELAYS");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["publish"], json!({"skipped": true}), "publish: {v}");
    assert!(v["publish"].get("acceptedBy").is_none(), "no acceptedBy when skipped");
    let pubs = t.publishes.lock().unwrap();
    assert!(pubs.is_empty(), "transport.publish skipped entirely");
    // Drop the guard before the control run: MockTransport::publish locks the
    // same mutex again, and std::sync::Mutex is not reentrant on one thread.
    drop(pubs);

    // control: with an explicit --relay the accepted variant is emitted
    let (code, out) = run(
        &[
            "publish",
            dir.to_string_lossy().as_ref(),
            "--id",
            "acme/x",
            "--nsec",
            secret_hex().as_str(),
            "--relay",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "control exit 0: {out}");
    let v2: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v2["publish"]["accepted"], true);
    assert!(v2["publish"]["acceptedBy"].is_array(), "acceptedBy array");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1, "one publish through the transport");
}
