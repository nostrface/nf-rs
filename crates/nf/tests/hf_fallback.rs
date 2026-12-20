//! Socket-free integration tests for universal Hugging Face upstream fallback,
//! non-LFS Git-OID verification, `nf revisions`, and one-step `--publish`
//! auto-archiving across `nf info`, `nf search`, `nf revisions`, `nf run`,
//! `nf pull`, and `nf seed`.

use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::hf_fallback::git_blob_oid_bytes;
use nf::relay::{PublishJson, RelayTransport};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct MockTransport {
    events: Mutex<Vec<nf_core::event::Event>>,
    publishes: Mutex<Vec<nf_core::event::Event>>,
}

impl MockTransport {
    fn empty() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            publishes: Mutex::new(Vec::new()),
        }
    }
    fn with_models(events: Vec<nf_core::event::Event>) -> Self {
        Self {
            events: Mutex::new(events),
            publishes: Mutex::new(Vec::new()),
        }
    }
}

impl RelayTransport for MockTransport {
    fn query(
        &self,
        _relays: &[String],
        _timeout_ms: u64,
        _filter: &Value,
    ) -> Result<Vec<nf_core::event::Event>, String> {
        let mut all = self.events.lock().unwrap().clone();
        all.extend(self.publishes.lock().unwrap().clone());
        Ok(all)
    }

    fn publish(
        &self,
        _relays: &[String],
        _timeout_ms: u64,
        event: &nf_core::event::Event,
    ) -> Result<PublishJson, String> {
        self.publishes.lock().unwrap().push(event.clone());
        Ok(PublishJson {
            accepted: true,
            accepted_by: vec!["mock".into()],
            rejected_by: vec![],
        })
    }
}

fn mock_relay_url() -> String {
    format!("{}://{}:1", "ws", "127.0.0.1")
}

fn fake_nsec() -> String {
    format!("{}{}", "01", "00".repeat(31))
}

fn sk() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = 1;
    s
}

fn run_cli(argv: &[&str], transport: &dyn RelayTransport) -> (i32, String) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(&argv, transport, &mut buf).unwrap_or_else(|e| {
        nf::util::write_json_compact(&mut buf, &json!({"ok": false, "error": e.0}));
        1
    });
    (code, String::from_utf8_lossy(&buf).to_string())
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-hf-fallback-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct FixtureSpec {
    fixture_path: PathBuf,
    gguf_bytes: Vec<u8>,
    gguf_sha256: String,
    cfg_bytes: Vec<u8>,
    cfg_git_oid: String,
    rev: String,
}

fn write_hf_fixture(dir: &PathBuf, tamper_cfg: bool) -> FixtureSpec {
    let gguf_bytes = b"GGUF\x03\x00\x00\x00deterministic-q4_k_m-weights-payload".to_vec();
    let gguf_sha256 = nf::util::sha256_hex_bytes(&gguf_bytes);
    let cfg_bytes = br#"{"architectures":["LlamaForCausalLM"],"model_type":"llama"}"#.to_vec();
    let cfg_git_oid = git_blob_oid_bytes(&cfg_bytes);
    let served_cfg = if tamper_cfg {
        b"{\"tampered\":true}".to_vec()
    } else {
        cfg_bytes.clone()
    };
    let rev = "4de83c75b119a35a7f09bd15f824cf4543de45f3".to_string();

    let gguf_arr: Vec<u64> = gguf_bytes.iter().map(|&b| b as u64).collect();
    let cfg_arr: Vec<u64> = served_cfg.iter().map(|&b| b as u64).collect();

    let doc = json!({
        "repo": {
            "id": "acme/unarchived-gguf",
            "sha": rev,
            "pipeline_tag": "text-generation",
            "tags": ["gguf", "license:apache-2.0"],
            "config": {"architectures": ["LlamaForCausalLM"], "model_type": "llama"},
            "safetensors": {"parameters": {"total": 7_000_000_000.0}}
        },
        "tree": [
            {
                "type": "file",
                "path": "config.json",
                "size": cfg_bytes.len(),
                "oid": cfg_git_oid,
            },
            {
                "type": "file",
                "path": "model-q4_k_m.gguf",
                "size": gguf_bytes.len(),
                "oid": "a".repeat(40),
                "lfs": {
                    "oid": format!("sha256:{gguf_sha256}"),
                    "size": gguf_bytes.len()
                }
            }
        ],
        "search": [
            {
                "id": "acme/unarchived-gguf",
                "sha": rev,
                "pipeline_tag": "text-generation",
                "tags": ["gguf", "license:apache-2.0"],
                "siblings": [
                    {"rfilename": "config.json", "size": cfg_bytes.len()},
                    {"rfilename": "model-q4_k_m.gguf", "size": gguf_bytes.len()}
                ]
            }
        ],
        "commits": [
            {
                "id": rev,
                "title": "Upload Q4_K_M GGUF",
                "date": "2026-12-19T12:00:00.000Z"
            },
            {
                "id": "1111111111111111111111111111111111111111",
                "title": "Initial commit",
                "date": "2026-12-01T00:00:00.000Z"
            }
        ],
        "files": {
            "config.json": cfg_arr,
            "model-q4_k_m.gguf": gguf_arr,
        }
    });

    let fixture_path = dir.join("hf-fixture.json");
    std::fs::write(&fixture_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    FixtureSpec {
        fixture_path,
        gguf_bytes,
        gguf_sha256,
        cfg_bytes,
        cfg_git_oid,
        rev,
    }
}

#[test]
fn info_search_and_revisions_fall_back_to_hf_and_honour_no_upstream() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("info-search-revs");
    let spec = write_hf_fixture(&dir, false);
    let relay = mock_relay_url();

    std::env::set_var("NF_HF_FIXTURE", &spec.fixture_path);

    // 1. nf info falls back to Hugging Face when unarchived on relays
    let t_empty = MockTransport::empty();
    let (code, out) = run_cli(&["info", "acme/unarchived-gguf", "--relays", &relay], &t_empty);
    assert_eq!(code, 0, "info fallback should succeed:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["archived"], false);
    assert_eq!(v["source"], "huggingface.co");
    assert_eq!(v["modelId"], "acme/unarchived-gguf");
    assert_eq!(v["revision"], spec.rev);
    assert_eq!(v["license"], "apache-2.0");
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(v["files"][0]["gitOid"], spec.cfg_git_oid);
    assert_eq!(v["files"][1]["sha256"], spec.gguf_sha256);

    // 2. --no-upstream disables HF fallback and preserves exact relay miss error
    let (code, out) = run_cli(
        &[
            "info",
            "acme/unarchived-gguf",
            "--no-upstream",
            "--relays",
            &relay,
        ],
        &t_empty,
    );
    assert_eq!(code, 1);
    assert!(
        out.contains("no kind-2003 event found for acme/unarchived-gguf"),
        "out: {out}"
    );

    // 3. nf search merges archived relay items + unarchived HF hits with --hf (deduping archived)
    let archived_ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "Archived Model".into(),
            model_id: "acme/archived-gguf".into(),
            info_hash_hex: "b".repeat(40),
            formats: vec!["gguf".into()],
            files: vec![nf_core::nip35::ModelFile {
                name: "a.gguf".into(),
                size: 128,
                sha256: Some("c".repeat(64)),
                pieces_root: None,
            }],
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();
    let t_with_one = MockTransport::with_models(vec![archived_ev]);
    let (code, out) = run_cli(&["search", "acme", "--hf", "--relays", &relay], &t_with_one);
    assert_eq!(code, 0, "search --hf:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["count"], 2);
    assert_eq!(v["results"][0]["modelId"], "acme/archived-gguf");
    assert_eq!(v["results"][1]["modelId"], "acme/unarchived-gguf");
    assert_eq!(v["results"][1]["archived"], false);

    // 4. nf revisions falls back to HF commit history when unarchived
    let (code, out) = run_cli(
        &["revisions", "acme/unarchived-gguf", "--relays", &relay],
        &t_empty,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "revisions fallback:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["archived"], false);
    assert_eq!(v["total"], 2);
    assert_eq!(v["revisions"][0]["revision"], spec.rev);
    assert_eq!(v["revisions"][0]["isLatest"], true);
    assert_eq!(v["revisions"][1]["isGenesis"], true);
}

#[test]
fn pull_verifies_lfs_and_non_lfs_git_oid_rejects_tamper_and_auto_archives_with_publish() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("pull-publish");
    let relay = mock_relay_url();

    // 1. Tampered non-LFS config.json must be rejected and never written to disk
    let bad_spec = write_hf_fixture(&dir, true);
    let bad_out_dir = dir.join("tampered-out");
    std::env::set_var("NF_HF_FIXTURE", &bad_spec.fixture_path);
    let t_bad = MockTransport::empty();
    let (code, out) = run_cli(
        &[
            "pull",
            "acme/unarchived-gguf",
            "--dir",
            bad_out_dir.to_str().unwrap(),
            "--no-p2p",
            "--relays",
            &relay,
        ],
        &t_bad,
    );
    assert_eq!(code, 1, "tampered non-LFS must fail:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    assert!(
        !bad_out_dir.join("config.json").exists(),
        "tampered non-LFS file must not be kept on disk"
    );

    // 2. Valid LFS + non-LFS pull with --publish packs BEP-47/52 .torrent and signs kind:2003
    let good_spec = write_hf_fixture(&dir, false);
    let good_out_dir = dir.join("verified-out");
    std::env::set_var("NF_HF_FIXTURE", &good_spec.fixture_path);
    let t_good = MockTransport::empty();
    let (code, out) = run_cli(
        &[
            "pull",
            "acme/unarchived-gguf",
            "--dir",
            good_out_dir.to_str().unwrap(),
            "--no-p2p",
            "--publish",
            "--nsec",
            &fake_nsec(),
            "--no-default-trackers",
            "--relays",
            &relay,
        ],
        &t_good,
    );
    std::env::remove_var("NF_HF_FIXTURE");

    assert_eq!(code, 0, "pull --publish should succeed:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["archived"], true);
    assert_eq!(v["source"], "huggingface.co");
    assert_eq!(v["infoHash"].as_str().unwrap().len(), 40);
    assert_eq!(v["infoHashV2"].as_str().unwrap().len(), 64);
    assert_eq!(v["publish"]["accepted"], true);
    assert_eq!(
        std::fs::read(good_out_dir.join("config.json")).unwrap(),
        good_spec.cfg_bytes
    );
    assert_eq!(
        std::fs::read(good_out_dir.join("model-q4_k_m.gguf")).unwrap(),
        good_spec.gguf_bytes
    );
    let torrent_path = PathBuf::from(v["torrentPath"].as_str().unwrap());
    assert!(torrent_path.is_file(), ".torrent written to disk");

    // Published kind:2003 event carries cryptographic signature + SHA-256 for BOTH files
    let pubs = t_good.publishes.lock().unwrap().clone();
    assert_eq!(pubs.len(), 1);
    assert!(nf_core::event::verify_event(&pubs[0]));
    let parsed = nf_core::nip35::parse_model_event(&pubs[0]).unwrap();
    assert_eq!(parsed.model_id, "acme/unarchived-gguf");
    assert_eq!(parsed.revision.as_deref(), Some(good_spec.rev.as_str()));
    assert_eq!(parsed.files.len(), 2);
    assert!(parsed.files.iter().all(|f| f.sha256.is_some()));

    // Now that the event is on relays, `nf revisions` serves it directly from relays!
    let (code, rev_out) = run_cli(
        &["revisions", "acme/unarchived-gguf", "--relays", &relay],
        &t_good,
    );
    assert_eq!(code, 0, "relay revisions:\n{rev_out}");
    let rv: Value = serde_json::from_str(&rev_out).unwrap();
    assert_eq!(rv["total"], 1);
    assert_eq!(rv["revisions"][0]["infoHash"], parsed.info_hash_hex);
}

#[test]
fn run_dry_run_resolves_unarchived_hf_model_and_verifies_cached_files() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("run-dry-run");
    let spec = write_hf_fixture(&dir, false);
    let model_dir = dir.join("cache");
    std::fs::create_dir_all(&model_dir).unwrap();
    std::fs::write(model_dir.join("config.json"), &spec.cfg_bytes).unwrap();
    std::fs::write(model_dir.join("model-q4_k_m.gguf"), &spec.gguf_bytes).unwrap();

    std::env::set_var("NF_HF_FIXTURE", &spec.fixture_path);
    let relay = mock_relay_url();
    let t = MockTransport::empty();
    let (code, out) = run_cli(
        &[
            "run",
            "acme/unarchived-gguf",
            "--dir",
            model_dir.to_str().unwrap(),
            "--dry-run",
            "--relays",
            &relay,
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");

    assert_eq!(code, 0, "run --dry-run on unarchived HF model:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["modelId"], "acme/unarchived-gguf");
    assert_eq!(v["cached"], true);
    assert_eq!(v["verified"], true);
    assert_eq!(v["formatKind"], "gguf");
}

#[test]
fn seed_publish_packs_and_publishes_unindexed_directory() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("seed-publish");
    let model_dir = dir.join("my-local-gguf");
    std::fs::create_dir_all(&model_dir).unwrap();
    std::fs::write(model_dir.join("weights.gguf"), vec![7u8; 2048]).unwrap();

    // Disable socket-binding engine so we test the unindexed --publish + match_torrent flow socket-free
    std::env::set_var("NF_ENGINE", "none");
    let relay = mock_relay_url();
    let t = MockTransport::empty();
    let (_code, out) = run_cli(
        &[
            "seed",
            model_dir.to_str().unwrap(),
            "--id",
            "acme/my-local-gguf",
            "--publish",
            "--no-upstream",
            "--no-default-trackers",
            "--nsec",
            &fake_nsec(),
            "--relays",
            &relay,
        ],
        &t,
    );
    std::env::remove_var("NF_ENGINE");

    // Reached load_engine after packing .torrent, signing kind:2003, publishing, and matching metainfo
    assert!(
        out.contains("torrent engine unavailable"),
        "expected engine gate after publish+match:\n{out}"
    );
    assert!(
        model_dir.join("my-local-gguf.torrent").is_file(),
        ".torrent written next to model files"
    );
    let pubs = t.publishes.lock().unwrap().clone();
    assert_eq!(pubs.len(), 1);
    assert!(nf_core::event::verify_event(&pubs[0]));
    let parsed = nf_core::nip35::parse_model_event(&pubs[0]).unwrap();
    assert_eq!(parsed.model_id, "acme/my-local-gguf");
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].name, "weights.gguf");
}
