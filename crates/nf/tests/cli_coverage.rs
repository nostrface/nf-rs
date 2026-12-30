//! Offline CLI coverage tests — goal #7860, fact #7990 items 1-12.
//!
//! MockTransport / run / make_model_event helpers replicate the minimal
//! pattern from crates/nf/tests/cli.rs (read-only copy — the helpers there
//! are private to that file, so they are replicated here).
//!
//! All tests run fully offline with no sockets to the public network: the
//! relay is replaced by MockTransport, the fake nsec is a 64-char hex secret
//! key (decode_secret_key accepts hex, bech32.rs:77-84), and fixtures are
//! local files. No faucet, no public relay/tracker/DHT/Hugging Face.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// A transport that returns canned model events and records publishes.
/// (replicated from crates/nf/tests/cli.rs)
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

/// Build a valid kind-2003 event (replicated from crates/nf/tests/cli.rs).
fn make_model_event(model_id: &str, title: &str, created_at: i64) -> Value {
    let input = nf_core::nip35::ModelPublishInput {
        title: title.into(),
        model_id: model_id.into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: Some("b".repeat(64)),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        license: Some("mit".into()),
        architecture: Some("llama".into()),
        quantization: Some("Q4".into()),
        params: Some("7B".into()),
        formats: vec!["gguf".into()],
        total_size: Some(1024),
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: 1024,
            sha256: Some("c".repeat(64)),
            pieces_root: None,
        }],
        trackers: vec!["udp://tracker.example".into()],
        web_seeds: vec![],
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        categories: vec!["openface".into()],
        description: Some("test model".into()),
        seeders: None,
        leechers: None,
        created_at: Some(created_at),
    };
    let mut secret = [0u8; 32];
    secret[31] = 1; // valid secp256k1 scalar (1)
    let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
    serde_json::to_value(&event).unwrap()
}

/// Fake 64-char hex secret key (scalar 1) — accepted by decode_secret_key.
fn fake_nsec() -> String {
    format!("{}{}", "01", "00".repeat(31))
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-cov-{name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

// ---- item 1: comment publishes kind-2004 with the social JSON keys ----

#[test]
fn comment_cli_publishes_kind2004_json_keys() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "comment",
            "org/test-model",
            "--content",
            "hi",
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], 2004);
    assert_eq!(v["modelId"], "org/test-model");
    assert!(v["modelEventId"].is_string(), "modelEventId present");
    assert_eq!(v["infoHash"], "a".repeat(40));
    assert_eq!(v["publish"]["accepted"], true);
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1, "one publish");
    assert_eq!(pubs[0].kind, 2004, "published event kind is 2004");
    assert_eq!(pubs[0].content, "hi");
}

// ---- item 2: comment without --content exits 1 ----

#[test]
fn comment_missing_content_exit1() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &["comment", "org/test-model", "--nsec", &fake_nsec(), "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("comment: --content is required"), "message: {out}");
}

// ---- item 3: seed-status publishes kind-2005 with default note "seeding" ----

#[test]
fn seed_status_cli_publishes_kind2005() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &["seed-status", "org/test-model", "--nsec", &fake_nsec(), "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], 2005);
    assert_eq!(v["modelId"], "org/test-model");
    assert_eq!(v["infoHash"], "a".repeat(40));
    assert_eq!(v["publish"]["accepted"], true);
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "seeding", "default note is \"seeding\"");
}

// ---- item 4: report --type spam publishes kind-1984 ----

#[test]
fn report_cli_valid_type_publishes_kind1984() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &["report", "org/test-model", "--type", "spam", "--nsec", &fake_nsec(), "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], 1984);
    assert_eq!(v["modelId"], "org/test-model");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 1984);
}

// ---- item 5: report --type bogus exits 1 with the reference message ----

#[test]
fn report_cli_invalid_type_exit1() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &["report", "org/test-model", "--type", "bogus", "--nsec", &fake_nsec(), "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("report: --type must be one of spam|scam|mislabeled|malware|other"), "message: {out}");
}

// ---- item 6: social command without --nsec/NF_NSEC exits 1 ----

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn social_missing_nsec_exit1() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("NF_NSEC");
    std::env::remove_var("OW_NSEC");
    std::env::set_var("NF_NO_SAVED_KEY", "1");
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(&["comment", "org/test-model", "--content", "hi", "--relays", "ws://127.0.0.1:1"], &t);
    std::env::remove_var("NF_NO_SAVED_KEY");
    assert_eq!(code, 1);
    assert!(
        out.contains("comment: --nsec nsec1... or NF_NSEC env is required"),
        "message: {out}"
    );
}

// ---- item 7: publish happy path emits the PublishResult keys ----

#[test]
fn publish_cli_success_json_keys() {
    let dir = temp_dir("publish-cli");
    let file = dir.join("model.gguf");
    std::fs::write(&file, vec![0u8; 1024]).unwrap();
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            dir.to_string_lossy().as_ref(),
            "--id",
            "org/test-model",
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["modelId"], "org/test-model");
    assert_eq!(v["infoHash"].as_str().unwrap().len(), 40, "infoHash hex40");
    assert_eq!(v["infoHashV2"].as_str().unwrap().len(), 64, "infoHashV2 hex64");
    let magnet = v["magnet"].as_str().expect("magnet");
    assert!(magnet.starts_with("magnet:?xt=urn:btih:"), "magnet dual xt: {magnet}");
    assert!(magnet.contains("xt=urn:btmh:"), "magnet carries urn:btmh too");
    let files = v["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "model.gguf");
    assert_eq!(files[0]["size"], 1024);
    assert!(files[0]["sha256"].is_string(), "files carry sha256");
    assert_eq!(v["publish"]["accepted"], true);
    // .torrent written next to the data (publish.rs:113-114)
    let torrents: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().map(|x| x == "torrent").unwrap_or(false))
        .collect();
    assert_eq!(torrents.len(), 1, "one .torrent file written");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2003, "kind-2003 event published");
}

// ---- item 8: download flag validation errors + parse-through flags ----

#[test]
fn download_cli_flag_errors() {
    let t = MockTransport::empty();
    let (code, out) = run(
        &["download", "org/test-model", "--seed-ratio", "-1", "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("--seed-ratio must be a positive number"), "message: {out}");

    let (code, out) = run(
        &["download", "org/test-model", "--peer-timeout", "abc", "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("invalid duration"), "message: {out}");

    let (code, out) = run(
        &["download", "org/test-model", "--bt-port", "0", "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("--bt-port must be an integer between 1 and 65535"), "message: {out}");

    // --no-dht/--no-default-trackers/--tracker/--revision/--author parse
    // through and reach the MockTransport "no kind-2003 event found" path
    let (code, out) = run(
        &[
            "download",
            "org/test-model",
            "--no-dht",
            "--no-default-trackers",
            "--tracker",
            "udp://127.0.0.1:1",
            "--revision",
            "abc",
            "--author",
            "org",
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("no kind-2003 event for org/test-model at revision abc"), "message: {out}");
}

// ---- item 9: needs_torrent_client JSON when engine is disabled ----

#[test]
fn download_needs_torrent_client_json() {
    // Event has no web seeds and NF_ENGINE=none disables the engine
    // (download.rs:146-159 needs_torrent_client path) — fully offline,
    // no tracker/DHT socket is opened. Env vars are removed inside this
    // single test; this file is its own test binary so other files are safe.
    std::env::set_var("NF_ENGINE", "none");
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let dir = temp_dir("dl-ntc");
    let (code, out) = run(
        &[
            "download",
            "org/test-model",
            "--dir",
            dir.to_string_lossy().as_ref(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["needs_torrent_client"], true);
    assert_eq!(v["modelId"], "org/test-model");
    assert_eq!(v["infoHash"], "a".repeat(40));
    assert_eq!(v["infoHashV2"], "b".repeat(64));
    assert!(v["reason"].is_string(), "reason present: {}", v["reason"]);
}

// ---- item 10: torznab caps XML structure ----

#[test]
fn torznab_caps_xml_structure() {
    let xml = nf::torznab::build_caps_xml();
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"), "xml decl");
    assert!(xml.contains("<caps>"), "root <caps>");
    assert!(xml.contains("</caps>"));
    assert!(xml.contains("<server title=\"NostrFace\""), "server element");
    assert!(xml.contains("<limits max=\"100\" />"), "limits element");
    assert!(xml.contains("<searching>"), "searching element");
    assert!(xml.contains("<search available=\"yes\" supportedParams=\"q\" />"), "search available");
    assert!(xml.contains("<categories>"), "categories element");
    assert!(
        xml.contains("<category id=\"2000\" name=\"AI Models\">"),
        "Newznab category 2000"
    );
}

// ---- item 11: torznab search XML item attrs ----

#[test]
fn torznab_search_xml_attrs() {
    let items = vec![nf::torznab::TorznabItem {
        title: "Test Model".into(),
        model_id: "org/test-model".into(),
        magnet: format!("magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{}", "a".repeat(40), "b".repeat(64)),
        info_hash: "a".repeat(40),
        size: 1024,
        pubdate: nf::torznab::rfc822(1000),
        categories: vec![],
        license: Some("mit".into()),
        sha256: Some("c".repeat(64)),
    }];
    let xml = nf::torznab::build_search_xml(&items);
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"), "xml decl");
    assert!(xml.contains("<rss version=\"2.0\""), "root <rss>");
    assert!(xml.contains("</rss>"));
    assert!(xml.contains("<item>"), "item element");
    assert!(xml.contains("<attr name=\"infohash\">"), "infohash attr");
    assert!(xml.contains(&format!("<attr name=\"modelId\">org/test-model</attr>")), "modelId attr");
    assert!(xml.contains("<attr name=\"license\">mit</attr>"), "license attr");
    assert!(xml.contains("<attr name=\"sha256\">"), "sha256 attr");
    assert!(xml.contains("<category xbtid=\"2000\""), "xbtid category");
    assert!(xml.contains("<enclosure url=\"magnet:?xt=urn:btih:"), "enclosure magnet");
    assert!(xml.contains("<title>Test Model</title>"), "title");
}

// ---- item 12: scrape --publish without --nsec exits 1 ----

#[test]
fn scrape_publish_requires_nsec_exit1() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("NF_NSEC");
    std::env::remove_var("OW_NSEC");
    std::env::set_var("NF_NO_SAVED_KEY", "1");
    let t = MockTransport::empty();
    let (code, out) = run(&["scrape", "--all", "--publish", "--relays", "ws://127.0.0.1:1"], &t);
    std::env::remove_var("NF_NO_SAVED_KEY");
    assert_eq!(code, 1);
    assert!(
        out.contains("scrape: --publish requires --nsec nsec1... or NF_NSEC env"),
        "message: {out}"
    );
}

// ---- item 13: publish --from-hf hf-prefill mode (fact #8139 gap 1) ----

#[test]
fn publish_from_hf_prefill_json() {
    let dir = temp_dir("publish-prefill");
    let fixture = dir.join("fixture.json");
    // No "sha" in the repo → revision stays None → optional prefill keys
    // are omitted (JSON.stringify drops undefined), and `next` falls back
    // to "main".
    let repo = json!({
        "id": "acme/tiny",
        "tags": ["transformers"],
    });
    let tree = json!([
        {
            "type": "file",
            "path": "model.gguf",
            "size": 1024,
            "oid": "e".repeat(40),
            "lfs": {"oid": "f".repeat(64), "size": 1024}
        }
    ]);
    std::fs::write(
        &fixture,
        serde_json::to_string_pretty(&json!({"repo": repo, "tree": tree})).unwrap(),
    )
    .unwrap();
    let out_dir = dir.join("out");
    // cli.ts:232-235 writeFile has no mkdir: --out must exist (parity)
    std::fs::create_dir_all(&out_dir).unwrap();
    std::env::set_var("NF_HF_FIXTURE", &fixture);
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            "--from-hf",
            "acme/tiny",
            "--out",
            out_dir.to_string_lossy().as_ref(),
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    // top-level key set EXACTLY {ok,mode,prefill,files,totalSize,next}
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["files", "mode", "next", "ok", "prefill", "totalSize"],
        "top-level key set"
    );
    assert_eq!(v["ok"], true);
    assert_eq!(v["mode"], "hf-prefill");
    assert_eq!(v["prefill"]["modelId"], "acme/tiny");
    assert_eq!(v["prefill"]["type"], "model");
    // optional keys omitted when None
    assert!(v["prefill"].get("revision").is_none(), "revision omitted");
    assert!(v["prefill"].get("webSeed").is_none(), "webSeed omitted");
    assert!(v["prefill"].get("license").is_none(), "license omitted");
    assert!(v["prefill"].get("params").is_none(), "params omitted");
    assert!(v["prefill"]["upstream"].is_string(), "upstream always present");
    assert_eq!(v["totalSize"], 1024);
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "model.gguf");
    assert!(files[0]["sha256"].is_string(), "camelCase sha256");
    assert!(files[0]["gitOid"].is_string(), "camelCase gitOid");
    // reference `next` literal — keeps "ow publish" verbatim, "main" fallback
    assert_eq!(
        v["next"].as_str().unwrap(),
        "download the repo files (at revision main) into a directory, then re-run: \
ow publish <dir> --id acme/tiny --from-hf acme/tiny [meta flags] --nsec ..."
    );
    // --out writes <out>/hf-prefill.json: 2-space pretty, no trailing newline
    let file_out = std::fs::read_to_string(out_dir.join("hf-prefill.json")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&file_out).unwrap(), v, "file matches stdout object");
    assert!(!file_out.ends_with('\n'), "no trailing newline");
    assert!(file_out.contains("\n  "), "2-space pretty format");

    // bare publish (no dir, no --from-hf) → usage error exit 1 {ok:false,error}
    let (code, out) = run(&["publish"], &t);
    assert_eq!(code, 1);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    assert!(v["error"].is_string());
}
