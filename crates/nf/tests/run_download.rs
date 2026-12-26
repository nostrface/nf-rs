//! Offline download/run parity tests (goal #7857): `nf run` JSON shapes per
//! apps/cli/src/run.ts:347-569 and the download deltas per
//! apps/cli/src/download.ts (:450 err availableRevisions, :519-528 engineReport,
//! :606 seeding, :624 seed line reason).
//!
//! All tests use the injected MockTransport and 127.0.0.1 fixtures only — no
//! public relays, trackers, DHT or Hugging Face are opened.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// A transport that returns canned model events and records publishes.
/// Same pattern as crates/nf/tests/cli.rs.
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

/// Build a valid kind-2003 event with the given files/web seeds/revision.
fn make_model_event(
    model_id: &str,
    files: Vec<Value>,
    revision: Option<&str>,
    web_seeds: Vec<String>,
) -> Value {
    let parsed_files: Vec<nf_core::nip35::ModelFile> = files
        .iter()
        .map(|v| {
            let name = v["name"].as_str().unwrap().to_string();
            let size = v["size"].as_u64().unwrap();
            let sha256 = v["sha256"].as_str().map(str::to_string);
            let pieces_root = v["pieces_root"].as_str().map(str::to_string);
            nf_core::nip35::ModelFile {
                name,
                size,
                sha256,
                pieces_root,
            }
        })
        .collect();
    let input = nf_core::nip35::ModelPublishInput {
        title: "test".into(),
        model_id: model_id.into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: Some("b".repeat(64)),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: revision.map(str::to_string),
        upstream: None,
        license: Some("mit".into()),
        architecture: None,
        quantization: None,
        params: None,
        formats: vec!["gguf".into()],
        total_size: Some(1024),
        files: parsed_files,
        trackers: vec![],
        web_seeds,
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        categories: vec![],
        description: None,
        seeders: None,
        leechers: None,
        created_at: Some(1700000000),
    };
    let mut secret = [0u8; 32];
    secret[31] = 1; // valid secp256k1 scalar (1)
    let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
    serde_json::to_value(&event).unwrap()
}

fn gguf_file(name: &str, sha256: &str, size: u64) -> Value {
    json!({"name": name, "size": size, "sha256": sha256, "pieces_root": null})
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-test-{name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

// ---- (c) run: dry-run JSON keys per run.ts:418-440 ----

#[test]
fn run_model_dry_run_json_keys_match_reference() {
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model-Q4_K_M.gguf", &"c".repeat(64), 1024)],
        None,
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let dir = temp_dir("run-dry");
    let (code, out) = run(
        &[
            "run",
            "org/test",
            "--dir",
            dir.to_str().unwrap(),
            "--dry-run",
        ],
        &t,
    );
    assert_eq!(code, 0, "dry-run exits 0: {out}");
    let v: Value = serde_json::from_str(&out).expect("dry-run JSON");
    // exact key set per run.ts:419-436 (preserve_order keeps the order)
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "ok",
            "dryRun",
            "modelId",
            "infoHash",
            "modelDir",
            "cached",
            "verified",
            "formatKind",
            "runtime",
            "command",
            "endpoint",
            "installHints",
        ],
        "dry-run key set/order: {keys:?}"
    );
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["dryRun"], json!(true));
    assert_eq!(v["modelId"], json!("org/test"));
    assert_eq!(v["formatKind"], json!("gguf"));
    assert_eq!(v["cached"], json!(false));
    assert_eq!(v["verified"], json!(false));
    assert_eq!(v["modelDir"], json!(dir.to_string_lossy().to_string()));
}

// ---- (c) run: tampered cache gate per run.ts:398-416 ----

#[test]
fn run_model_refuses_tampered_cache() {
    let sha = "c".repeat(64);
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &sha, 1024)],
        None,
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let dir = temp_dir("run-tampered");
    std::fs::write(dir.join("model.gguf"), b"wrong bytes").unwrap();
    let (code, out) = run(&["run", "org/test", "--dir", dir.to_str().unwrap()], &t);
    assert_eq!(code, 1, "tampered cache exits 1");
    let v: Value = serde_json::from_str(&out).expect("tampered JSON");
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["verified"], json!(false));
    assert_eq!(
        v["error"],
        json!("SHA-256 verification failed on cached weights before load — refusing to execute tampered files")
    );
    assert_eq!(v["modelId"], json!("org/test"));
    assert_eq!(v["modelDir"], json!(dir.to_string_lossy().to_string()));
    let tampered = v["tampered"].as_array().expect("tampered array");
    assert_eq!(tampered.len(), 1);
    assert_eq!(tampered[0]["name"], json!("model.gguf"));
    assert_eq!(tampered[0]["status"], json!("tampered"));
}

// ---- (c) run: pull failure error JSON per run.ts:466-481 ----

#[test]
fn run_model_pull_failure_returns_error_json() {
    // unreachable loopback webseed (127.0.0.1:1) — offline, no public network
    let sha = "c".repeat(64);
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &sha, 1024)],
        None,
        vec!["http://127.0.0.1:1/".into()],
    );
    let t = MockTransport::with_models(vec![ev]);
    let dir = temp_dir("run-pullfail");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (code, out) = run(
        &["run", "org/test", "--dir", dir.to_str().unwrap(), "--no-p2p"],
        &t,
    );
    assert_eq!(code, 1, "pull failure propagates the download exit code");
    let v: Value = serde_json::from_str(&out).expect("pull-failure JSON");
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["error"], json!("failed to pull verified weights before load"));
    assert_eq!(v["modelId"], json!("org/test"));
    assert_eq!(v["modelDir"], json!(dir.to_string_lossy().to_string()));
    assert!(
        v["downloadOutput"].as_str().unwrap().contains("model.gguf"),
        "downloadOutput carries the download report: {}",
        out
    );
}

// ---- (c) run: no-runtime exit 1 with installHints per run.ts:504-523 ----

#[test]
fn run_model_no_runtime_exit_1() {
    // only a .txt file: kind "unknown" → no runtime plan even with full PATH
    let dir = temp_dir("run-noruntime");
    let content = b"weights-ish bytes";
    std::fs::write(dir.join("notes.txt"), content).unwrap();
    let sha = nf_core::verify::sha256_file(&dir.join("notes.txt").to_string_lossy()).unwrap();
    let ev = make_model_event(
        "org/test",
        vec![json!({"name": "notes.txt", "size": content.len(), "sha256": sha, "pieces_root": null})],
        None,
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(&["run", "org/test", "--dir", dir.to_str().unwrap()], &t);
    assert_eq!(code, 1, "no runtime exits 1");
    let v: Value = serde_json::from_str(&out).expect("no-runtime JSON");
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["verified"], json!(true));
    assert_eq!(v["cached"], json!(true));
    assert_eq!(v["formatKind"], json!("unknown"));
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("no local unknown runtime was found in PATH"),
        "error text: {}",
        out
    );
    assert_eq!(v["installHints"].as_array().unwrap().len(), 1);
}

// ---- (c) run: launches the installed runtime and returns its exit code ----

#[test]
fn run_model_launches_installed_runtime() {
    static PATH_LOCK: Mutex<()> = Mutex::new(());
    let _lock = PATH_LOCK.lock().unwrap();

    let dir = temp_dir("run-launch");
    let gguf_bytes = b"fake weights";
    std::fs::write(dir.join("model.gguf"), gguf_bytes).unwrap();
    let sha = nf_core::verify::sha256_file(&dir.join("model.gguf").to_string_lossy()).unwrap();
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &sha, gguf_bytes.len() as u64)],
        None,
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);

    // fake llama-cli shell/cmd script on PATH; it records its cwd to prove spawn
    let bin_dir = temp_dir("run-bin");
    let marker = bin_dir.join("launch-cwd.txt");
    #[cfg(windows)]
    {
        let script = bin_dir.join("llama-cli.cmd");
        std::fs::write(
            &script,
            format!("@echo off\r\ncd > \"{}\"\r\nexit /b 0\r\n", marker.display()),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        let script = bin_dir.join("llama-cli");
        std::fs::write(
            &script,
            format!("#!/bin/sh\npwd > \"{}\"\nexit 0\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
        }
    }
    let _ = std::fs::remove_file(&marker);
    let orig_path = std::env::var_os("PATH");
    std::env::set_var("PATH", &bin_dir);
    let (code, out) = run(
        &[
            "run",
            "org/test",
            "--dir",
            dir.to_str().unwrap(),
            "--runtime",
            "llama-cli",
        ],
        &t,
    );
    match orig_path {
        Some(p) => std::env::set_var("PATH", p),
        None => std::env::remove_var("PATH"),
    }
    assert_eq!(code, 0, "runtime exit code is returned: {out}");
    assert!(
        out.contains("\"runtime\": \"llama-cli\""),
        "launch JSON: {out}"
    );
    assert!(out.contains("\"ok\": true"), "launch JSON: {out}");
    assert!(
        out.contains("\"verified\": true"),
        "launch JSON: {out}"
    );
    // the spawned script ran with cwd = modelDir (run.ts:549-569)
    let cwd = std::fs::read_to_string(&marker).expect("runtime script ran and wrote its cwd");
    assert_eq!(
        std::fs::canonicalize(cwd.trim()).unwrap(),
        std::fs::canonicalize(&dir).unwrap(),
        "spawn cwd is modelDir"
    );
}

// ---- (a) download: err path availableRevisions per download.ts:446-451 ----

#[test]
fn download_err_has_available_revisions() {
    let rev = "abc1234deadbeef1234abc1234deadbeef1234abcd";
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &"c".repeat(64), 1024)],
        Some(rev),
        vec![],
    );
    let t = MockTransport::with_models(vec![ev]);
    let dir = temp_dir("dl-rev");
    let (code, out) = run(
        &[
            "download",
            "org/test",
            "--revision",
            "9999999",
            "--dir",
            dir.to_str().unwrap(),
        ],
        &t,
    );
    assert_eq!(code, 1);
    let v: Value = serde_json::from_str(&out).expect("err JSON");
    assert_eq!(v["ok"], json!(false));
    assert_eq!(
        v["error"],
        json!("no kind-2003 event for org/test at revision 9999999")
    );
    assert_eq!(v["availableRevisions"], json!([rev]));
}

// ---- (b) download: final p2p object matches engineReport ----

#[test]
fn download_final_p2p_keys_match_reference() {
    // --no-p2p → engineReport is the unused shape {used:false}
    let sha = "c".repeat(64);
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &sha, 1024)],
        None,
        vec!["http://127.0.0.1:1/".into()],
    );
    let t = MockTransport::with_models(vec![ev]);
    let dir = temp_dir("dl-p2pkeys");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (code, out) = run(
        &[
            "download",
            "org/test",
            "--dir",
            dir.to_str().unwrap(),
            "--no-p2p",
        ],
        &t,
    );
    assert_eq!(code, 1); // unreachable webseed → file missing
    let v: Value = serde_json::from_str(&out).expect("final JSON");
    // unused shape: exactly {used:false} — no engine/error/complete/transports
    assert_eq!(v["p2p"], json!({"used": false}));
    assert_eq!(v["results"][0]["status"], json!("missing"));
    assert!(v["results"][0]["name"] == json!("model.gguf"));
}

// ---- (b) download: engine ran but fetch stayed incomplete → used:true ----

#[test]
fn download_p2p_incomplete_emits_used_true_key_set() {
    static ENGINE_ENV_LOCK: Mutex<()> = Mutex::new(());
    let _lock = ENGINE_ENV_LOCK.lock().unwrap();

    let sha = "c".repeat(64);
    let ev = make_model_event(
        "org/test",
        vec![gguf_file("model.gguf", &sha, 1024)],
        None,
        vec!["http://127.0.0.1:1/".into()],
    );
    let t = MockTransport::with_models(vec![ev]);

    // Case 1 — engine constructed and ran but stayed incomplete (no trackers,
    // no DHT, unreachable webseed): download.ts:519-527 emits used:true with
    // the full key set (reason omitted — the engine does not classify it).
    std::env::remove_var("NF_ENGINE");
    std::env::remove_var("OW_ENGINE");
    let dir = temp_dir("dl-incomplete");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (code, out) = run(
        &[
            "download",
            "org/test",
            "--dir",
            dir.to_str().unwrap(),
            "--no-default-trackers",
            "--no-dht",
        ],
        &t,
    );
    assert_eq!(code, 1, "incomplete fetch exits 1: {out}");
    let v: Value = serde_json::from_str(&out).expect("final JSON");
    let p2p = v["p2p"].as_object().expect("p2p object");
    let keys: Vec<&str> = p2p.keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "used",
            "engine",
            "transports",
            "complete",
            "error",
            "downloaded",
            "peers",
        ],
        "incomplete p2p key set/order: {keys:?}"
    );
    assert_eq!(p2p["used"], json!(true));
    assert_eq!(p2p["engine"], json!("webtorrent"));
    assert_eq!(p2p["transports"], json!(["tcp"]));
    assert_eq!(p2p["complete"], json!(false));
    assert_eq!(p2p["error"], json!("no peers answered the tracker announces"));
    assert_eq!(p2p["downloaded"], json!(0));
    assert_eq!(p2p["peers"], json!(0));

    // Control — NF_ENGINE=none: genuinely-no-engine shape {used:false, error}
    // (download.ts:479 engineReport = {used:false, error: loaded.error}).
    std::env::set_var("NF_ENGINE", "none");
    let dir2 = temp_dir("dl-noengine");
    let _ = std::fs::remove_dir_all(&dir2);
    std::fs::create_dir_all(&dir2).unwrap();
    let (code2, out2) = run(
        &[
            "download",
            "org/test",
            "--dir",
            dir2.to_str().unwrap(),
            "--no-default-trackers",
            "--no-dht",
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");
    assert_eq!(code2, 1, "no-engine download exits 1: {out2}");
    let v2: Value = serde_json::from_str(&out2).expect("final JSON");
    let p2p2 = v2["p2p"].as_object().expect("p2p object");
    let keys2: Vec<&str> = p2p2.keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys2,
        vec!["used", "error"],
        "no-engine p2p key set/order: {keys2:?}"
    );
    assert_eq!(p2p2["used"], json!(false));
    assert_eq!(
        p2p2["error"],
        json!("disabled by NF_ENGINE=none (or OW_ENGINE=none)")
    );
}

// ---- (b) download: seed line carries reason (download.ts:624) ----

#[test]
fn download_seed_line_has_reason() {
    use nf::engine::SeedStats;
    // ratio satisfied → reason "ratio"
    let policy = nf::util::SeedPolicy {
        ratio: Some(1.0),
        time_ms: None,
    };
    let stats = SeedStats {
        uploaded: 2048,
        ratio: 2.0,
        seeded_ms: 12,
    };
    let line = nf::download::seed_line_json("aaaa1111bbbb2222cccc3333dddd4444eeee5555", &policy, &stats);
    let keys: Vec<&str> = line.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys,
        vec!["ok", "seeded", "infoHash", "reason", "uploaded", "ratio", "seededMs"],
        "seed line key set/order: {keys:?}"
    );
    assert_eq!(line["ok"], json!(true));
    assert_eq!(line["seeded"], json!(true));
    assert_eq!(line["reason"], json!("ratio"));
    assert_eq!(line["uploaded"], json!(2048));
    assert_eq!(line["seededMs"], json!(12));
    // time policy only → reason "time"
    let policy2 = nf::util::SeedPolicy {
        ratio: None,
        time_ms: Some(1000),
    };
    let stats2 = SeedStats {
        uploaded: 0,
        ratio: 0.0,
        seeded_ms: 1000,
    };
    let line2 = nf::download::seed_line_json("hash", &policy2, &stats2);
    assert_eq!(line2["reason"], json!("time"));
    // no policy → reason "stopped"
    let line3 = nf::download::seed_line_json("hash", &nf::util::SeedPolicy::default(), &stats2);
    assert_eq!(line3["reason"], json!("stopped"));
}