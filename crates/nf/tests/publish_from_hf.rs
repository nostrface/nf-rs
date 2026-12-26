//! Offline tests for `publish --from-hf` (goal #7857, fact #8168).
//!
//! Patterned on crates/nf/tests/cli.rs hf_import_fixture_camelcase_gitoid_sha256
//! and crates/nf/tests/cli_coverage.rs: NF_HF_FIXTURE injects a local fixture
//! (parsed exactly like hf_import.rs:16-62), the relay is MockTransport, the
//! nsec is a fake 64-char hex secret (scalar 1). Fully offline: no public
//! relays/trackers/DHT/Hugging Face.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};

/// Serialize every test that touches NF_HF_FIXTURE (env is process-global).
static ENV_LOCK: Mutex<()> = Mutex::new(());

struct MockTransport {
    publishes: Mutex<Vec<nf_core::event::Event>>,
}

impl MockTransport {
    fn empty() -> Self {
        MockTransport { publishes: Mutex::new(vec![]) }
    }
}

impl RelayTransport for MockTransport {
    fn query(&self, _relays: &[String], _timeout_ms: u64, _filter: &Value) -> Result<Vec<nf_core::event::Event>, String> {
        Ok(vec![])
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

/// Fake 64-char hex secret key (scalar 1) — accepted by decode_secret_key.
fn fake_nsec() -> String {
    format!("{}{}", "01", "00".repeat(31))
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-pubhf-{name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

const FAKE_SHA: &str = "d"; // 40 chars of repo sha

fn repo_sha() -> String {
    FAKE_SHA.repeat(40)
}

/// Fixture {repo, tree} with an LFS sha256 for model.gguf.
fn lfs_fixture(dir: &std::path::Path, sha256_hex: &str, size: u64) -> std::path::PathBuf {
    let fixture = dir.join("fixture.json");
    let repo = json!({
        "id": "acme/tiny",
        "sha": repo_sha(),
        "license": "mit",
        "tags": ["transformers", "llama"],
    });
    let tree = json!([
        {
            "type": "file",
            "path": "model.gguf",
            "size": size,
            "oid": "e".repeat(40),
            "lfs": {"oid": sha256_hex, "size": size}
        }
    ]);
    std::fs::write(
        &fixture,
        serde_json::to_string_pretty(&json!({"repo": repo, "tree": tree})).unwrap(),
    )
    .unwrap();
    fixture
}

#[test]
fn publish_from_hf_dir_pins_upstream_matching() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("match");
    let model_dir = dir.join("tiny");
    std::fs::create_dir_all(&model_dir).unwrap();
    let bytes = b"fake gguf bytes";
    std::fs::write(model_dir.join("model.gguf"), bytes).unwrap();
    let sha = nf_core::sha256_file(model_dir.join("model.gguf").to_str().unwrap()).unwrap();
    let fixture = lfs_fixture(&dir, &sha, bytes.len() as u64);

    std::env::set_var("NF_HF_FIXTURE", &fixture);
    std::env::remove_var("NF_RELAYS");
    let t = MockTransport::empty();
    // NOTE: no --id — modelId must default to --from-hf (cli.ts:264)
    let (code, out) = run(
        &[
            "publish",
            model_dir.to_str().unwrap(),
            "--from-hf",
            "acme/tiny",
            "--relay",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    // PublishResult top-level key set (publish.ts:277-296) + revision/upstream
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "event",
            "files",
            "formats",
            "infoHash",
            "infoHashV2",
            "magnet",
            "modelId",
            "name",
            "ok",
            "pieceLength",
            "publish",
            "revision",
            "torrentPath",
            "totalSize",
            "trackers",
            "type",
            "upstream",
            "warnings",
        ],
        "top-level key set"
    );
    assert_eq!(v["ok"], true);
    assert_eq!(v["modelId"], "acme/tiny", "modelId defaults to --from-hf");
    assert_eq!(v["revision"], repo_sha());
    assert_eq!(v["upstream"], "https://huggingface.co/acme/tiny");
    assert_eq!(v["warnings"], json!([]), "all files present in upstream");
    assert_eq!(v["publish"]["accepted"], true);
    // flat web seed = hf resolve base pinned to the revision (cli.ts:257-258)
    let tags = v["event"]["tags"].as_array().unwrap();
    let flat: Vec<&Value> = tags
        .iter()
        .filter(|t| {
            t[0] == "webseed" && t.get(2).and_then(|x| x.as_str()) == Some("flat")
        })
        .collect();
    assert!(
        flat.iter().any(|t| t[1]
            == format!("https://huggingface.co/acme/tiny/resolve/{}/", repo_sha())),
        "flat web seed present: {tags:?}"
    );
}

#[test]
fn publish_from_hf_dir_mismatch_exits_1() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("mismatch");
    let model_dir = dir.join("tiny");
    std::fs::create_dir_all(&model_dir).unwrap();
    std::fs::write(model_dir.join("model.gguf"), b"tampered bytes").unwrap();
    // fixture pins a DIFFERENT sha256 than the local bytes
    let fixture = lfs_fixture(&dir, &"a".repeat(64), 14);

    std::env::set_var("NF_HF_FIXTURE", &fixture);
    std::env::remove_var("NF_RELAYS");
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            model_dir.to_str().unwrap(),
            "--from-hf",
            "acme/tiny",
            "--relay",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 1, "exit 1: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(
        v["error"],
        format!(
            "publish: local bytes differ from upstream revision {} for: model.gguf",
            repo_sha()
        ),
        "exact pinning error"
    );
}

#[test]
fn publish_from_hf_dir_no_hf_webseed_omits_flat_seed() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("nowebseed");
    let model_dir = dir.join("tiny");
    std::fs::create_dir_all(&model_dir).unwrap();
    let bytes = b"fake gguf bytes";
    std::fs::write(model_dir.join("model.gguf"), bytes).unwrap();
    let sha = nf_core::sha256_file(model_dir.join("model.gguf").to_str().unwrap()).unwrap();
    let fixture = lfs_fixture(&dir, &sha, bytes.len() as u64);

    std::env::set_var("NF_HF_FIXTURE", &fixture);
    std::env::remove_var("NF_RELAYS");
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            model_dir.to_str().unwrap(),
            "--from-hf",
            "acme/tiny",
            "--no-hf-webseed",
            "--relay",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let tags = v["event"]["tags"].as_array().unwrap();
    let flat: Vec<&Value> = tags
        .iter()
        .filter(|t| {
            t[0] == "webseed" && t.get(2).and_then(|x| x.as_str()) == Some("flat")
        })
        .collect();
    assert!(flat.is_empty(), "--no-hf-webseed omits the hf webSeed: {tags:?}");
    // revision/upstream still default from hf metadata
    assert_eq!(v["revision"], repo_sha());
    assert_eq!(v["upstream"], "https://huggingface.co/acme/tiny");
}

#[test]
fn publish_from_hf_dir_gitoid_only_file_pins_blob_oid() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("gitoid");
    let model_dir = dir.join("tiny");
    std::fs::create_dir_all(&model_dir).unwrap();
    let bytes = b"plain lfs-less file";
    std::fs::write(model_dir.join("model.gguf"), bytes).unwrap();
    // git blob oid = sha1("blob <size>\0" + bytes)
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", bytes.len()));
    h.update(bytes);
    let oid = h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();

    let fixture = dir.join("fixture.json");
    let repo = json!({
        "id": "acme/tiny",
        "sha": repo_sha(),
        "tags": ["transformers"],
    });
    let tree = json!([
        {
            "type": "file",
            "path": "model.gguf",
            "size": bytes.len(),
            "oid": oid
        }
    ]);
    std::fs::write(
        &fixture,
        serde_json::to_string_pretty(&json!({"repo": repo, "tree": tree})).unwrap(),
    )
    .unwrap();

    std::env::set_var("NF_HF_FIXTURE", &fixture);
    std::env::remove_var("NF_RELAYS");
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            model_dir.to_str().unwrap(),
            "--from-hf",
            "acme/tiny",
            "--relay",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "git-blob-oid match exits 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["warnings"], json!([]));
    assert_eq!(v["publish"]["accepted"], true);
}

#[test]
fn publish_from_hf_prefill_json() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("prefill");
    let fixture = dir.join("fixture.json");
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

    std::env::set_var("NF_HF_FIXTURE", &fixture);
    let t = MockTransport::empty();
    let (code, out) = run(&["publish", "--from-hf", "acme/tiny"], &t);
    std::env::remove_var("NF_HF_FIXTURE");
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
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
    assert!(v["prefill"].get("revision").is_none(), "revision omitted");
    assert!(v["prefill"].get("webSeed").is_none(), "webSeed omitted");
    assert!(v["next"].as_str().unwrap().contains("ow publish"));
}

#[test]
fn publish_without_id_or_from_hf_exits_1() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("noid");
    let model_dir = dir.join("tiny");
    std::fs::create_dir_all(&model_dir).unwrap();
    std::fs::write(model_dir.join("model.gguf"), b"x").unwrap();

    let t = MockTransport::empty();
    let (code, out) = run(&["publish", model_dir.to_str().unwrap()], &t);
    assert_eq!(code, 1);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
}

#[test]
fn publish_follows_symlinks_guards_loops_and_excludes_windows_junk() {
    let _g = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("symlink-junk");
    let _ = std::fs::remove_dir_all(&dir);
    let blobs = dir.join("blobs");
    let model_dir = dir.join("pack");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::create_dir_all(model_dir.join("weights")).unwrap();

    let weight_bytes = b"deterministic-symlinked-weights";
    let blob_file = blobs.join("sha256-blob");
    std::fs::write(&blob_file, weight_bytes).unwrap();

    let linked_weight = model_dir.join("weights").join("model.safetensors");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&blob_file, &linked_weight).unwrap();
        // Directory symlink cycle pointing back to model_dir must not infinite-loop
        std::os::unix::fs::symlink(&model_dir, model_dir.join("weights").join("cycle")).unwrap();
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(&blob_file, &linked_weight)
            .or_else(|_| std::fs::hard_link(&blob_file, &linked_weight))
            .unwrap();
    }

    // Windows & macOS junk files must be excluded; .gitattributes must be preserved
    std::fs::write(model_dir.join("desktop.ini"), b"junk").unwrap();
    std::fs::write(model_dir.join("weights").join("THUMBS.DB"), b"junk").unwrap();
    std::fs::write(model_dir.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(model_dir.join(".gitattributes"), b"*.safetensors filter=lfs\n").unwrap();

    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            model_dir.to_str().unwrap(),
            "--id",
            "acme/symlink-pack",
            "--relay",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    assert_eq!(code, 0, "publish with symlinked weights must exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let file_names: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        file_names,
        vec![".gitattributes", "weights/model.safetensors"],
        "must include symlinked weight + .gitattributes and exclude desktop.ini / THUMBS.DB / .DS_Store"
    );
}