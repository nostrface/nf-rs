//! Feature parity integration tests:
//!   - IPFS `["ipfs", "<cid>"]` tags, `publish --ipfs`, `search`/`info` `ipfsCids`,
//!     and SHA-256-verified IPFS gateway fallback in `download`.
//!   - `6529` IPFS pin enrichment (`parse_6529_manifest`, strict `repo+revision`
//!     or full weight-shard SHA-256 matching, CLI dry-run + publish + dedup).
//!   - BEP-47/52 slice seeding (`--slice` in `download` & `seed-status`,
//!     `librqbit` `only_files_regex` selective slice fetch/seed).
//!   - `cross-seed` watch-rescan `fileHashCache` + `failedSwarmFingerprints` dedup.
//!
//! 100% offline (loopback HTTP/BitTorrent servers + MockTransport).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use nf::cli::{dispatch, DownloadInput};
use nf::cross_seed::{scan_local_stores_with_cache, ScanRoot};
use nf::import::{match_6529_pins, parse_6529_manifest, Pin6529Record};
use nf::relay::{PublishJson, RelayTransport};
use nf::rqbit_engine::{build_exact_files_regex, RqbitEngine, RqbitEngineOptions, RqbitSource};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct MockTransport {
    events: Mutex<Vec<nf_core::event::Event>>,
    publishes: Mutex<Vec<nf_core::event::Event>>,
}

impl MockTransport {
    fn with_models(events: Vec<nf_core::event::Event>) -> Self {
        Self {
            events: Mutex::new(events),
            publishes: Mutex::new(Vec::new()),
        }
    }
    fn empty() -> Self {
        Self::with_models(vec![])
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

fn run(argv: &[&str], transport: &dyn RelayTransport) -> (i32, String) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(&argv, transport, &mut buf).unwrap_or_else(|e| {
        nf::util::write_json_compact(&mut buf, &json!({"ok": false, "error": e.0}));
        1
    });
    (code, String::from_utf8_lossy(&buf).to_string())
}

fn fake_nsec() -> String {
    format!("{}{}", "01", "00".repeat(31))
}

fn sk() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = 1;
    s
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-parity-feat-{name}-{}-{}",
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

/// Minimal loopback HTTP server serving a static path->(status, body) map.
struct MiniHttpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl MiniHttpServer {
    fn start(routes: HashMap<String, (u16, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);
        let routes = Arc::new(routes);
        let join = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                }
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let (status, body) = routes
                    .get(&path)
                    .cloned()
                    .unwrap_or_else(|| (404, b"not found".to_vec()));
                let reason = if status == 200 { "OK" } else { "Not Found" };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Self {
            port,
            hits,
            stop,
            join: Some(join),
        }
    }

    fn base_url(&self) -> String {
        std::env::set_var("NF_ALLOW_LOOPBACK_WEBSEEDS", "1");
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for MiniHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

// ---------------------------------------------------------------------------
// 1. IPFS tags: publish --ipfs, search/info ipfsCids, download IPFS fallback
// ---------------------------------------------------------------------------

#[test]
fn publish_ipfs_tags_and_search_info_surface_ipfs_cids() {
    let dir = temp_dir("pub-ipfs");
    std::fs::write(dir.join("model.gguf"), vec![42u8; 1024]).unwrap();
    let cid1 = "bafybeicmmuhtbhi6jntxg347rukzvlad7clu2w2xdn5pkwdtjnsjinsqva";
    let cid2 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            dir.to_str().unwrap(),
            "--id",
            "org/ipfs-model",
            "--ipfs",
            cid1,
            "--ipfs",
            cid2,
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
            "--no-default-trackers",
        ],
        &t,
    );
    assert_eq!(code, 0, "publish exit 0:\n{out}");
    let pubs = t.publishes.lock().unwrap().clone();
    assert_eq!(pubs.len(), 1);
    let parsed = nf_core::nip35::parse_model_event(&pubs[0]).unwrap();
    assert_eq!(parsed.ipfs_cids, vec![cid1.to_string(), cid2.to_string()]);

    // search surfaces ipfsCids
    let (code, out) = run(
        &["search", "ipfs-model", "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["results"][0]["ipfsCids"], json!([cid1, cid2]));

    // info surfaces ipfsCids
    let (code, out) = run(
        &["info", "org/ipfs-model", "--relays", "ws://127.0.0.1:1"],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ipfsCids"], json!([cid1, cid2]));

    // invalid --ipfs CID errors cleanly
    let (code, out) = run(
        &[
            "publish",
            dir.to_str().unwrap(),
            "--id",
            "org/bad-ipfs",
            "--ipfs",
            "not-a-valid-cid",
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("invalid IPFS CID"), "out: {out}");
}

#[test]
fn download_falls_back_to_sha256_verified_ipfs_gateway_after_webseed() {
    let _lock = ENV_LOCK.lock().unwrap();
    let cid = "bafybeicmmuhtbhi6jntxg347rukzvlad7clu2w2xdn5pkwdtjnsjinsqva";
    let payload = b"verified-ipfs-model-weights-bytes".to_vec();
    let sha = nf::util::sha256_hex_bytes(&payload);

    let mut routes = HashMap::new();
    // Primary webseed serves tampered bytes -> must fail over to IPFS gateway!
    routes.insert("/broken/weights.bin".into(), (200, b"CORRUPT".to_vec()));
    // Local IPFS gateway serves the real bytes
    routes.insert(format!("/ipfs/{cid}/weights.bin"), (200, payload.clone()));
    let srv = MiniHttpServer::start(routes);

    let ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "IPFS Fallback".into(),
            model_id: "org/ipfs-fallback".into(),
            info_hash_hex: "a".repeat(40),
            files: vec![nf_core::nip35::ModelFile {
                name: "weights.bin".into(),
                size: payload.len() as u64,
                sha256: Some(sha),
                pieces_root: None,
            }],
            flat_web_seeds: vec![format!("{}/broken/", srv.base_url())],
            ipfs_cids: vec![cid.into()],
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();

    let out_dir = temp_dir("dl-ipfs-fallback");
    std::env::set_var("NF_IPFS_GATEWAYS", format!("{}/ipfs/", srv.base_url()));
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "download",
            "org/ipfs-fallback",
            "--dir",
            out_dir.to_str().unwrap(),
            "--no-p2p",
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    std::env::remove_var("NF_IPFS_GATEWAYS");

    assert_eq!(code, 0, "download should succeed via IPFS fallback:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["results"][0]["status"], "verified");
    assert!(v["results"][0]["url"]
        .as_str()
        .unwrap()
        .contains(&format!("/ipfs/{cid}/weights.bin")));
    assert_eq!(std::fs::read(out_dir.join("weights.bin")).unwrap(), payload);
    assert!(
        srv.hits.load(Ordering::SeqCst) >= 2,
        "must try primary webseed then fall back to IPFS gateway"
    );
}

// ---------------------------------------------------------------------------
// 2. 6529 IPFS pin enrichment (strict repo+rev or full weight-shard SHA-256)
// ---------------------------------------------------------------------------

#[test]
fn import_6529_strict_matching_rejects_partial_overlap_and_wrong_revision() {
    let cid = "bafybeicmmuhtbhi6jntxg347rukzvlad7clu2w2xdn5pkwdtjnsjinsqva";
    let sha1 = "1".repeat(64);
    let sha2 = "2".repeat(64);
    let sha3 = "3".repeat(64);
    let tok_sha = "9".repeat(64);

    // Non-weight files (11 MiB tokenizer.json) must NOT enter file_sha256s
    let pin_tok = parse_6529_manifest(
        "tok-test",
        cid,
        &json!({
            "files": [
                {"path": "tokenizer.json", "bytes": 11_422_654, "role": "tokenizer", "sha256": tok_sha},
                {"path": "model-00001.safetensors", "bytes": 4_000_000_000u64, "role": "weights", "sha256": sha1},
            ]
        }),
        0,
    )
    .unwrap();
    assert_eq!(pin_tok.file_sha256s, vec![sha1.clone()]);

    // Event A: exact repo + revision match
    let ev_a = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Model A".into(),
                model_id: "org/model-a".into(),
                info_hash_hex: "a".repeat(40),
                revision: Some("rev1111111".into()),
                files: vec![nf_core::nip35::ModelFile {
                    name: "shard1.safetensors".into(),
                    size: 2 * 1024 * 1024,
                    sha256: Some("f".repeat(64)),
                    pieces_root: None,
                }],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();

    // Event B: SAME repo as pin, DIFFERENT revision -> must NOT match!
    let ev_b_wrong_rev = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Model A v2".into(),
                model_id: "org/model-a".into(),
                info_hash_hex: "b".repeat(40),
                revision: Some("rev2222222".into()),
                files: vec![nf_core::nip35::ModelFile {
                    name: "shard1.safetensors".into(),
                    size: 2 * 1024 * 1024,
                    sha256: Some("e".repeat(64)),
                    pieces_root: None,
                }],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();

    // Event C: different repo, ALL weight shards match -> MUST match by sha256
    let ev_c_full_sha = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Mirror C".into(),
                model_id: "mirror/model-c".into(),
                info_hash_hex: "c".repeat(40),
                files: vec![
                    nf_core::nip35::ModelFile {
                        name: "part1.safetensors".into(),
                        size: 2 * 1024 * 1024,
                        sha256: Some(sha1.clone()),
                        pieces_root: None,
                    },
                    nf_core::nip35::ModelFile {
                        name: "part2.safetensors".into(),
                        size: 2 * 1024 * 1024,
                        sha256: Some(sha2.clone()),
                        pieces_root: None,
                    },
                ],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();

    // Event D: fine-tune sharing ONLY 1 of 2 weight shards -> MUST NOT match!
    let ev_d_partial = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Finetune D".into(),
                model_id: "other/finetune-d".into(),
                info_hash_hex: "d".repeat(40),
                files: vec![
                    nf_core::nip35::ModelFile {
                        name: "part1.safetensors".into(),
                        size: 2 * 1024 * 1024,
                        sha256: Some(sha1.clone()),
                        pieces_root: None,
                    },
                    nf_core::nip35::ModelFile {
                        name: "part2.safetensors".into(),
                        size: 2 * 1024 * 1024,
                        sha256: Some(sha3.clone()),
                        pieces_root: None,
                    },
                ],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();

    let pin = Pin6529Record {
        name: "model-a-pin".into(),
        files_cid: cid.into(),
        hf_repo: Some("org/model-a".into()),
        hf_revision: Some("rev1111111".into()),
        file_sha256s: vec![sha1, sha2],
        total_bytes: 4 * 1024 * 1024,
    };

    let matches = match_6529_pins(&[ev_a, ev_b_wrong_rev, ev_c_full_sha, ev_d_partial], &[pin]);
    assert_eq!(matches.len(), 2, "only exact repo+rev and full-shard sha256 match");
    assert!(matches
        .iter()
        .any(|m| m.event.model_id == "org/model-a" && m.matched_by == "repo+revision"));
    assert!(matches
        .iter()
        .any(|m| m.event.model_id == "mirror/model-c" && m.matched_by == "sha256"));
}

#[test]
fn import_6529_cli_enriches_and_deduplicates() {
    let cid = "bafybeicmmuhtbhi6jntxg347rukzvlad7clu2w2xdn5pkwdtjnsjinsqva";
    let sha = "a".repeat(64);
    let rev = "4de83c75b119a35a7f09bd15f824cf4543de45f3";

    let mut routes = HashMap::new();
    routes.insert(
        "/index.json".into(),
        (
            200,
            serde_json::to_vec(&json!({
                "models": [{"name": "qwen2.5-7b-gguf", "filesCid": cid, "totalBytes": 4_683_075_360u64}]
            }))
            .unwrap(),
        ),
    );
    routes.insert(
        "/manifests/qwen2.5-7b-gguf.json".into(),
        (
            200,
            serde_json::to_vec(&json!({
                "name": "qwen2.5-7b-gguf",
                "files": [{
                    "path": "qwen2.5-7b-instruct-q4_k_m.gguf",
                    "bytes": 4_700_000_000u64,
                    "role": "weights",
                    "sha256": sha,
                    "source": {
                        "host": "huggingface.co",
                        "repo": "Qwen/Qwen2.5-7B-Instruct-GGUF",
                        "revision": rev
                    }
                }]
            }))
            .unwrap(),
        ),
    );
    let srv = MiniHttpServer::start(routes);

    let orig = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "Qwen2.5-7B-Instruct-GGUF".into(),
            model_id: "Qwen/Qwen2.5-7B-Instruct-GGUF".into(),
            info_hash_hex: "1".repeat(40),
            revision: Some(rev.into()),
            files: vec![nf_core::nip35::ModelFile {
                name: "qwen2.5-7b-instruct-q4_k_m.gguf".into(),
                size: 4_700_000_000,
                sha256: Some(sha),
                pieces_root: None,
            }],
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();

    let t = MockTransport::with_models(vec![orig]);
    // 1. Dry-run
    let (code, out) = run(
        &[
            "import",
            "6529",
            "--url",
            &srv.base_url(),
            "--relays",
            "ws://127.0.0.1:1",
            "--dry-run",
        ],
        &t,
    );
    assert_eq!(code, 0, "dry-run exit 0:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["matched"], 1);
    assert_eq!(v["items"][0]["ipfsCid"], cid);
    assert_eq!(v["items"][0]["alreadyTagged"], false);

    // 2. Live enrich publish
    let (code, out) = run(
        &[
            "import",
            "6529",
            "--url",
            &srv.base_url(),
            "--relays",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    assert_eq!(code, 0, "enrich exit 0:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["published"], 1);
    assert_eq!(v["items"][0]["status"], "enriched");
    let pubs = t.publishes.lock().unwrap().clone();
    assert_eq!(pubs.len(), 1);
    let enriched = nf_core::nip35::parse_model_event(&pubs[0]).unwrap();
    assert_eq!(enriched.ipfs_cids, vec![cid.to_string()]);
    assert!(enriched.categories.contains(&"ipfs-6529".to_string()));

    // 3. Second run sees the enriched event and skips it
    let (code, out) = run(
        &[
            "import",
            "6529",
            "--url",
            &srv.base_url(),
            "--relays",
            "ws://127.0.0.1:1",
            "--nsec",
            &fake_nsec(),
        ],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["published"], 0);
    assert_eq!(v["skippedExisting"], 1);
}

// ---------------------------------------------------------------------------
// 3. BEP-47/52 Slice Seeding (--slice on download + seed-status + librqbit)
// ---------------------------------------------------------------------------

#[test]
fn download_slice_fetches_only_target_slice_and_rejects_unknown_slice() {
    let f1 = b"shard-zero-content-aaaa".to_vec();
    let f2 = b"shard-one-content-bbbb".to_vec();
    let mut routes = HashMap::new();
    routes.insert("/seed/a-shard.bin".into(), (200, f1.clone()));
    routes.insert("/seed/b-shard.bin".into(), (200, f2.clone()));
    let srv = MiniHttpServer::start(routes);

    let ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "Sliced Model".into(),
            model_id: "org/sliced".into(),
            info_hash_hex: "b".repeat(40),
            files: vec![
                nf_core::nip35::ModelFile {
                    name: "a-shard.bin".into(),
                    size: f1.len() as u64,
                    sha256: Some(nf::util::sha256_hex_bytes(&f1)),
                    pieces_root: None,
                },
                nf_core::nip35::ModelFile {
                    name: "b-shard.bin".into(),
                    size: f2.len() as u64,
                    sha256: Some(nf::util::sha256_hex_bytes(&f2)),
                    pieces_root: None,
                },
            ],
            flat_web_seeds: vec![format!("{}/seed/", srv.base_url())],
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();
    let t = MockTransport::with_models(vec![ev]);

    // Target 30 bytes -> a-shard.bin (23B) in s00, b-shard.bin (22B) in s01
    let dir = temp_dir("dl-slice-s01");
    let mut buf = Vec::new();
    let code = nf::download::run_download(
        &DownloadInput {
            model_id: "org/sliced".into(),
            dir: dir.to_string_lossy().to_string(),
            relays: vec!["ws://127.0.0.1:1".into()],
            revision: None,
            slice: Some("s1".into()),
            slice_target_bytes: Some(30),
            authors: vec![],
            p2p: false,
            no_default_trackers: true,
            peer_timeout_ms: None,
            stall_timeout_ms: None,
            trackers: vec![],
            seed: Some(nf::util::SeedPolicy {
                ratio: None,
                time_ms: Some(100),
            }),
            engine_options: nf::util::EngineOptions::default(),
        },
        &t,
        &mut buf,
    )
    .unwrap();
    let out = String::from_utf8_lossy(&buf).to_string();
    assert_eq!(code, 0, "slice download exit 0:\n{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["slice"], "s01");
    assert_eq!(v["totalSlices"], 2);
    assert_eq!(v["sliceFiles"], 1);
    assert_eq!(v["results"].as_array().unwrap().len(), 1);
    assert_eq!(v["results"][0]["name"], "b-shard.bin");
    assert!(dir.join("b-shard.bin").exists());
    assert!(!dir.join("a-shard.bin").exists(), "s00 file must NOT be downloaded");
    // Partial slice seeding warning when no .torrent is present on disk
    assert!(
        v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("slice s01 verified on disk")),
        "warnings: {}",
        v["warnings"]
    );

    // Unknown slice via CLI returns exit 1 + availableSlices
    let (code, out) = run(
        &[
            "pull",
            "org/sliced",
            "--dir",
            dir.to_str().unwrap(),
            "--slice",
            "s99",
            "--no-p2p",
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 1);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    assert!(v["error"].as_str().unwrap().contains("unknown slice"));
    assert!(v["availableSlices"].is_array());
}

#[test]
fn seed_status_cli_emits_normalized_slice_tags() {
    let ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "Model".into(),
            model_id: "org/sliced-status".into(),
            info_hash_hex: "c".repeat(40),
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();
    let t = MockTransport::with_models(vec![ev]);
    let (code, out) = run(
        &[
            "seed-status",
            "org/sliced-status",
            "--slice",
            "s00",
            "--slice",
            "S3",
            "--slice",
            "3",
            "--nsec",
            &fake_nsec(),
            "--relays",
            "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "seed-status exit 0:\n{out}");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    let parsed = nf_core::social::parse_seeding_status_event(&pubs[0]).unwrap();
    assert_eq!(parsed.slices, vec!["s00".to_string(), "s03".to_string()]);
    assert_eq!(parsed.note, "seeding slices s00,s03");
}

#[test]
fn librqbit_selective_slice_fetch_downloads_only_selected_file() {
    let seed_dir = temp_dir("rqbit-slice-seed");
    let leech_dir = temp_dir("rqbit-slice-leech");

    let payload_a: Vec<u8> = (0..40_000).map(|i| ((i * 5 + 3) % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..40_000).map(|i| ((i * 11 + 7) % 251) as u8).collect();
    std::fs::write(seed_dir.join("a.bin"), &payload_a).unwrap();
    std::fs::write(seed_dir.join("b.bin"), &payload_b).unwrap();

    let built = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: "sliced-hybrid".into(),
        files: vec![
            nf_core::hybrid::HybridFileSource {
                path: "a.bin".into(),
                source: nf_core::hybrid::FileSource::Path(seed_dir.join("a.bin")),
                length: Some(payload_a.len()),
            },
            nf_core::hybrid::HybridFileSource {
                path: "b.bin".into(),
                source: nf_core::hybrid::FileSource::Path(seed_dir.join("b.bin")),
                length: Some(payload_b.len()),
            },
        ],
        piece_length: 16384,
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        build_exact_files_regex(&["b.bin".into()]).as_deref(),
        Some("^(?:b\\.bin)$")
    );

    let seeder = RqbitEngine::new(
        seed_dir.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: None,
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .unwrap();
    let seed_addr = seeder.listen_addr().unwrap();
    let _seed_handle = seeder
        .seed_torrent(built.torrent.clone(), &seed_dir, vec![])
        .unwrap();

    let leecher = RqbitEngine::new(
        leech_dir.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: None,
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .unwrap();
    let only_b = vec!["b.bin".to_string()];
    let outcome = leecher
        .fetch_torrent_files(
            RqbitSource::TorrentBytes(built.torrent.clone()),
            &leech_dir,
            vec![],
            vec![seed_addr],
            Some(&only_b),
            Duration::from_secs(10),
            Duration::from_secs(15),
        )
        .unwrap();
    assert!(outcome.complete, "selective slice fetch must complete: {outcome:?}");
    assert_eq!(std::fs::read(leech_dir.join("b.bin")).unwrap(), payload_b);
    assert!(
        !leech_dir.join("a.bin").exists() || std::fs::metadata(leech_dir.join("a.bin")).unwrap().len() == 0,
        "unselected slice file a.bin must not be downloaded"
    );

    leecher.shutdown();
    seeder.shutdown();

    // Now partial-seed ONLY b.bin from leech_dir (a.bin is absent!) and verify
    // a third peer can pull b.bin directly from the partial slice seeder.
    let partial_seeder = RqbitEngine::new(
        leech_dir.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: None,
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .unwrap();
    let partial_addr = partial_seeder.listen_addr().unwrap();
    let partial_handle = partial_seeder
        .seed_torrent_files(built.torrent.clone(), &leech_dir, vec![], Some(&only_b))
        .unwrap();
    assert!(partial_handle.is_complete(), "partial slice seeder must verify selected slice");

    let leech_dir2 = temp_dir("rqbit-slice-leech2");
    let leecher2 = RqbitEngine::new(
        leech_dir2.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: None,
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .unwrap();
    let outcome2 = leecher2
        .fetch_torrent_files(
            RqbitSource::TorrentBytes(built.torrent),
            &leech_dir2,
            vec![],
            vec![partial_addr],
            Some(&only_b),
            Duration::from_secs(10),
            Duration::from_secs(15),
        )
        .unwrap();
    assert!(outcome2.complete, "peer must fetch slice from partial seeder: {outcome2:?}");
    assert_eq!(std::fs::read(leech_dir2.join("b.bin")).unwrap(), payload_b);
    leecher2.shutdown();
    partial_seeder.shutdown();
}

// ---------------------------------------------------------------------------
// 4. Cross-seed watch-rescan stability: fileHashCache + failedSwarmFingerprints
// ---------------------------------------------------------------------------

#[test]
fn cross_seed_file_hash_cache_skips_rehashing_unchanged_files() {
    let store = temp_dir("xseed-hash-cache");
    let content = b"unchanged-model-weights-payload".to_vec();
    let sha = nf::util::sha256_hex_bytes(&content);
    let fpath = store.join("weights.gguf");
    std::fs::write(&fpath, &content).unwrap();

    let ev = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Cached Model".into(),
                model_id: "org/cached".into(),
                info_hash_hex: "d".repeat(40),
                files: vec![nf_core::nip35::ModelFile {
                    name: "weights.gguf".into(),
                    size: content.len() as u64,
                    sha256: Some(sha.clone()),
                    pieces_root: None,
                }],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();

    let roots = vec![ScanRoot {
        kind: "custom".into(),
        dir: store.to_string_lossy().to_string(),
    }];
    let mut cache: HashMap<String, String> = HashMap::new();

    // First scan hashes the file once
    let (m1, s1) = scan_local_stores_with_cache(&roots, std::slice::from_ref(&ev), Some(&mut cache));
    assert_eq!(s1.files_hashed, 1);
    assert!(m1.contains_key(&sha));
    assert_eq!(cache.len(), 1);

    // Second scan with unchanged file reuses cache -> 0 files hashed!
    let (m2, s2) = scan_local_stores_with_cache(&roots, std::slice::from_ref(&ev), Some(&mut cache));
    assert_eq!(s2.files_hashed, 0, "unchanged file must hit file_hash_cache");
    assert!(m2.contains_key(&sha));

    // Mutate file size -> new cache key -> re-hashes!
    let content2 = b"unchanged-model-weights-payload-v2".to_vec();
    let sha2 = nf::util::sha256_hex_bytes(&content2);
    std::fs::write(&fpath, &content2).unwrap();
    let ev2 = nf_core::nip35::parse_model_event(
        &nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: "Cached Model v2".into(),
                model_id: "org/cached".into(),
                info_hash_hex: "e".repeat(40),
                files: vec![nf_core::nip35::ModelFile {
                    name: "weights.gguf".into(),
                    size: content2.len() as u64,
                    sha256: Some(sha2.clone()),
                    pieces_root: None,
                }],
                created_at: Some(1_700_000_000),
                ..Default::default()
            },
            &sk(),
        )
        .unwrap(),
    )
    .unwrap();
    let (m3, s3) = scan_local_stores_with_cache(&roots, &[ev2], Some(&mut cache));
    assert_eq!(s3.files_hashed, 1, "modified file must invalidate cache key and re-hash");
    assert!(m3.contains_key(&sha2));
}

#[test]
fn cross_seed_watch_memoizes_mismatched_swarm_across_rescans() {
    let _lock = ENV_LOCK.lock().unwrap();
    let store = temp_dir("xseed-mismatch-memo");
    let staging = temp_dir("xseed-mismatch-staging");
    let content = b"mismatch-model-bytes".to_vec();
    let sha = nf::util::sha256_hex_bytes(&content);
    std::fs::write(store.join("mismatch.gguf"), &content).unwrap();

    // Deliberately bogus infohash so rebuild_torrent always mismatches!
    let ev = nf_core::nip35::create_model_event(
        &nf_core::nip35::ModelPublishInput {
            title: "Mismatched".into(),
            model_id: "org/mismatched".into(),
            info_hash_hex: "f".repeat(40),
            files: vec![nf_core::nip35::ModelFile {
                name: "mismatch.gguf".into(),
                size: content.len() as u64,
                sha256: Some(sha),
                pieces_root: None,
            }],
            created_at: Some(1_700_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();
    let t = MockTransport::with_models(vec![ev]);

    let (code, out) = run(
        &[
            "cross-seed",
            "--dir",
            store.to_str().unwrap(),
            "--staging-dir",
            staging.to_str().unwrap(),
            "--watch",
            "100ms",
            "--seed-time",
            "350ms",
            "--relay",
            "ws://127.0.0.1:9",
        ],
        &t,
    );
    assert_eq!(code, 0, "watch run with mismatched swarm must exit 0:\n{out}");
    assert!(out.contains("\"status\": \"mismatch\""), "initial scan reports mismatch:\n{out}");
    assert!(!out.contains("watch-adopted"), "mismatched swarm must not be adopted");
    // Staged symlink directory exists from initial pass; ensure clean exit with 0 swarms
    assert!(out.contains("\"swarms\":0"));
    assert!(Path::new(&staging).join("f".repeat(40)).exists());
}
