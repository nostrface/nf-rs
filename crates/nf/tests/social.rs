//! Social/torznab JSON-key parity tests (intent 8131, fact #8129 deltas):
//! (1) comment/seed-status/report publish sub-object must serialize
//!     acceptedBy/rejectedBy (camelCase) as in apps/cli/src/social.ts:36,
//!     never accepted_by/rejected_by;
//! (2) torznab --json search output must be JSON.stringify(..., null, 2)
//!     (2-space pretty) as in apps/cli/src/torznab.ts:216, while the caps
//!     JSON shape stays identical.
//! Offline only: injected mock transports, loopback fixture relays, no
//! public relays/trackers/DHT/HF.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};
use nf::torznab::{handle_api_request, TorznabItem};

struct MockTransport {
    events: Vec<nf_core::event::Event>,
    publishes: Mutex<Vec<nf_core::event::Event>>,
    queries: Mutex<Vec<Value>>,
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
            queries: Mutex::new(Vec::new()),
        }
    }
}

impl RelayTransport for MockTransport {
    fn query(&self, _relays: &[String], _timeout_ms: u64, filter: &Value) -> Result<Vec<nf_core::event::Event>, String> {
        self.queries.lock().unwrap().push(filter.clone());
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
        architecture: None,
        quantization: None,
        params: None,
        formats: vec!["gguf".into()],
        total_size: Some(1024),
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: 1024,
            sha256: Some("c".repeat(64)),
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

// ---- (1) social publish sub-object uses camelCase acceptedBy/rejectedBy ----

#[test]
fn comment_publish_json_uses_camelcase_acceptedby_rejectedby() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "comment", "org/test-model", "--content", "hi", "--nsec", &fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    assert!(out.contains("\"acceptedBy\""), "camelCase acceptedBy key: {out}");
    assert!(out.contains("\"rejectedBy\""), "camelCase rejectedBy key: {out}");
    assert!(!out.contains("accepted_by"), "no snake_case accepted_by: {out}");
    assert!(!out.contains("rejected_by"), "no snake_case rejected_by: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["publish"]["accepted"], true);
    assert_eq!(v["publish"]["acceptedBy"], json!(["mock"]));
    assert_eq!(v["publish"]["rejectedBy"], json!([]));
}

#[test]
fn seed_status_publish_json_uses_camelcase_acceptedby_rejectedby() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model", "--nsec", &fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    assert!(out.contains("\"acceptedBy\""), "camelCase acceptedBy key: {out}");
    assert!(out.contains("\"rejectedBy\""), "camelCase rejectedBy key: {out}");
    assert!(!out.contains("accepted_by"), "no snake_case accepted_by: {out}");
    assert!(!out.contains("rejected_by"), "no snake_case rejected_by: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["kind"], 2005);
    assert_eq!(v["publish"]["acceptedBy"], json!(["mock"]));
}

#[test]
fn report_publish_json_uses_camelcase_acceptedby_rejectedby() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "report", "org/test-model", "--type", "spam", "--nsec", &fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    assert!(out.contains("\"acceptedBy\""), "camelCase acceptedBy key: {out}");
    assert!(out.contains("\"rejectedBy\""), "camelCase rejectedBy key: {out}");
    assert!(!out.contains("accepted_by"), "no snake_case accepted_by: {out}");
    assert!(!out.contains("rejected_by"), "no snake_case rejected_by: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["kind"], 1984);
    assert_eq!(v["publish"]["acceptedBy"], json!(["mock"]));
}

// ---- (2) torznab --json search output is 2-space pretty (torznab.ts:216) ----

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
fn torznab_search_json_is_two_space_pretty_and_roundtrips() {
    let item = sample_item();
    let (body, status) = handle_api_request("/api?t=search&q=sample", true, &[item]);
    assert_eq!(status, 200);
    // torznab.ts:216 — JSON.stringify({ok,t,q,count,results}, null, 2)
    assert!(
        body.starts_with("{\n  \"ok\": true"),
        "2-space newline format at head: {}",
        &body[..body.len().min(40)]
    );
    assert!(body.contains("\n  \"count\":"), "2-space indented count key: {body}");
    // parses back to the same object and re-serializes identically to
    // serde_json::to_string_pretty (proves the emit is pretty, not compact)
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(serde_json::to_string_pretty(&v).unwrap(), body);
    assert_eq!(v["ok"], true);
    assert_eq!(v["t"], "search");
    assert_eq!(v["q"], "sample");
    assert_eq!(v["count"], 1);
    assert_eq!(v["results"][0]["modelId"], "org/sample");
}

#[test]
fn torznab_caps_json_shape_stays_unchanged() {
    // caps JSON shape must be untouched by the pretty-search change
    let (body, status) = handle_api_request("/api?t=caps", true, &[]);
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["caps"]["search"], json!(["q"]));
    assert_eq!(v["caps"]["tvsearch"], json!(["q"]));
}

#[test]
fn social_resolve_model_event_filters_by_d_tag() {
    let t = MockTransport::with_models(vec![make_model_event(
        "mlx-community/Qwen4-35B-A3B-oQ4e-mtp",
        "Qwen4 35B MLX",
        1000,
    )]);
    let (code, out) = run(
        &[
            "seed-status",
            "mlx-community/Qwen4-35B-A3B-oQ4e-mtp",
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let queries = t.queries.lock().unwrap();
    assert_eq!(queries.len(), 1);
    assert_eq!(
        queries[0]["#d"],
        json!(["mlx-community/Qwen4-35B-A3B-oQ4e-mtp"]),
        "resolve_model_event must filter by #d so older models are returned: {:?}",
        queries[0]
    );
}