//! Integration tests for `nf serve` / `nf hf-proxy` (`HF_ENDPOINT` proxy).
//! Parity of `apps/cli/test/hf-proxy.test.ts` plus datasets, path traversal,
//! DNS rebinding, and method enforcement. 100% offline.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use nf_core::nip35::{create_model_event, parse_model_event, ModelFile, ModelPublishInput, ModelType};
use serde_json::{json, Value};

use nf::hf_proxy::{
    has_unsafe_path_segment, parse_byte_range, parse_hf_proxy_path, start_hf_proxy_server,
    ByteRangeResult, HfProxyOptions, ParsedRoute,
};

fn sk() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = 7;
    s
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-hfproxy-{name}-{}-{}",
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

struct MiniHttpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl MiniHttpServer {
    fn start(routes: HashMap<String, (u16, String, Vec<u8>)>) -> Self {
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
                let (status, ct, body) = routes
                    .get(&path)
                    .cloned()
                    .unwrap_or_else(|| (404, "text/plain".into(), b"not found".to_vec()));
                let reason = if status == 200 { "OK" } else { "Not Found" };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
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
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Raw HTTP/1.1 request helper so we can test custom Host headers, Range, HEAD, POST, and percent-encoded paths.
fn raw_http(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    write!(stream, "{method} {path} HTTP/1.1\r\n").unwrap();
    if !has_host {
        write!(stream, "Host: 127.0.0.1:{port}\r\n").unwrap();
    }
    for (k, v) in extra_headers {
        write!(stream, "{k}: {v}\r\n").unwrap();
    }
    write!(stream, "Connection: close\r\n\r\n").unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let hdr_text = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = hdr_text.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, hdrs, raw[sep + 4..].to_vec())
}

#[test]
fn parses_hf_routes_rejects_traversal_and_parses_byte_ranges() {
    assert_eq!(parse_hf_proxy_path("/health"), Some(ParsedRoute::Health));
    assert_eq!(
        parse_hf_proxy_path("/api/models/Qwen/Qwen2.5-7B"),
        Some(ParsedRoute::RepoInfo {
            repo_type: ModelType::Model,
            repo_id: "Qwen/Qwen2.5-7B".into(),
            revision: None,
        })
    );
    assert_eq!(
        parse_hf_proxy_path("/api/datasets/cais/mmlu/revision/abc1234"),
        Some(ParsedRoute::RepoInfo {
            repo_type: ModelType::Dataset,
            repo_id: "cais/mmlu".into(),
            revision: Some("abc1234".into()),
        })
    );
    assert_eq!(
        parse_hf_proxy_path("/api/models/org/repo/tree/main/sub/dir"),
        Some(ParsedRoute::Tree {
            repo_type: ModelType::Model,
            repo_id: "org/repo".into(),
            revision: "main".into(),
            subdir: "sub/dir".into(),
        })
    );
    assert_eq!(
        parse_hf_proxy_path("/Qwen/Qwen2.5-7B/resolve/main/weights/model.gguf"),
        Some(ParsedRoute::Resolve {
            repo_type: ModelType::Model,
            repo_id: "Qwen/Qwen2.5-7B".into(),
            revision: "main".into(),
            file_path: "weights/model.gguf".into(),
        })
    );
    assert_eq!(
        parse_hf_proxy_path("/datasets/cais/mmlu/resolve/main/dev/test.parquet"),
        Some(ParsedRoute::Resolve {
            repo_type: ModelType::Dataset,
            repo_id: "cais/mmlu".into(),
            revision: "main".into(),
            file_path: "dev/test.parquet".into(),
        })
    );

    // Traversal rejections
    for bad in [
        "/org/repo/resolve/main/..%2Fetc/passwd",
        "/org/repo/resolve/main/../secret",
        "/org/repo/resolve/main/%2e%2e/secret",
        "/org/repo/resolve/main/a%5cb",
        "/org/repo/resolve/main/a%00b",
        "/org/repo/resolve/main/./file",
    ] {
        assert!(parse_hf_proxy_path(bad).is_none(), "must reject {bad}");
        assert!(has_unsafe_path_segment(bad), "unsafe detector for {bad}");
    }

    // Byte ranges
    assert_eq!(
        parse_byte_range(Some("bytes=0-9"), 100),
        ByteRangeResult::Range { start: 0, end: 9 }
    );
    assert_eq!(
        parse_byte_range(Some("bytes=90-"), 100),
        ByteRangeResult::Range { start: 90, end: 99 }
    );
    assert_eq!(
        parse_byte_range(Some("bytes=-10"), 100),
        ByteRangeResult::Range { start: 90, end: 99 }
    );
    assert_eq!(
        parse_byte_range(Some("bytes=200-300"), 100),
        ByteRangeResult::Unsatisfiable
    );
}

#[test]
fn hf_proxy_end_to_end_models_datasets_range_tamper_traversal_and_upstream() {
    let good_bytes = b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec();
    let good_sha = nf::util::sha256_hex_bytes(&good_bytes);
    let tampered_bytes = b"EVIL TAMPERED WEIGHTS PAYLOAD!!!!".to_vec();
    let expected_tamper_sha = nf::util::sha256_hex_bytes(b"real weights that do not match");
    let cfg_bytes = br#"{"model_type":"qwen2"}"#.to_vec();
    let cfg_sha = nf::util::sha256_hex_bytes(&cfg_bytes);
    let ds_bytes = b"parquet-dataset-shard-bytes".to_vec();
    let ds_sha = nf::util::sha256_hex_bytes(&ds_bytes);

    let mut ws_routes = HashMap::new();
    ws_routes.insert(
        "/good/weights/model.gguf".into(),
        (200, "application/octet-stream".into(), good_bytes.clone()),
    );
    ws_routes.insert(
        "/good/config.json".into(),
        (200, "application/json".into(), cfg_bytes.clone()),
    );
    ws_routes.insert(
        "/good/tampered.bin".into(),
        (200, "application/octet-stream".into(), tampered_bytes.clone()),
    );
    ws_routes.insert(
        "/ds/dev/test.parquet".into(),
        (200, "application/octet-stream".into(), ds_bytes.clone()),
    );
    let ws_srv = MiniHttpServer::start(ws_routes);

    let mut up_routes = HashMap::new();
    up_routes.insert(
        "/api/models/unindexed/repo".into(),
        (
            200,
            "application/json".into(),
            serde_json::to_vec(&json!({"id": "unindexed/repo", "sha": "up123"})).unwrap(),
        ),
    );
    let up_srv = MiniHttpServer::start(up_routes);

    let rev = "deadbeef1234567890abcdef1234567890abcdef";
    let model_ev = parse_model_event(
        &create_model_event(
            &ModelPublishInput {
                title: "Test Qwen".into(),
                model_id: "acme/test-qwen".into(),
                model_type: Some(ModelType::Model),
                info_hash_hex: "a".repeat(40),
                revision: Some(rev.into()),
                formats: vec!["gguf".into()],
                license: Some("apache-2.0".into()),
                flat_web_seeds: vec![format!("{}/good/", ws_srv.base_url())],
                files: vec![
                    ModelFile {
                        name: "config.json".into(),
                        size: cfg_bytes.len() as u64,
                        sha256: Some(cfg_sha),
                        pieces_root: None,
                    },
                    ModelFile {
                        name: "weights/model.gguf".into(),
                        size: good_bytes.len() as u64,
                        sha256: Some(good_sha.clone()),
                        pieces_root: None,
                    },
                    ModelFile {
                        name: "tampered.bin".into(),
                        size: tampered_bytes.len() as u64,
                        sha256: Some(expected_tamper_sha),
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

    let dataset_ev = parse_model_event(
        &create_model_event(
            &ModelPublishInput {
                title: "MMLU".into(),
                model_id: "cais/mmlu".into(),
                model_type: Some(ModelType::Dataset),
                info_hash_hex: "b".repeat(40),
                revision: Some("1111222233334444555566667777888899990000".into()),
                formats: vec!["parquet".into()],
                flat_web_seeds: vec![format!("{}/ds/", ws_srv.base_url())],
                files: vec![ModelFile {
                    name: "dev/test.parquet".into(),
                    size: ds_bytes.len() as u64,
                    sha256: Some(ds_sha),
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

    let cache_dir = temp_dir("cache");
    let events = vec![model_ev, dataset_ev];
    let events_for_loader = events.clone();

    let proxy = start_hf_proxy_server(
        HfProxyOptions {
            port: 0,
            relays: vec![],
            cache_dir: Some(cache_dir.clone()),
            p2p: false,
            upstream_fallback: true,
            upstream_base: up_srv.base_url(),
            ..Default::default()
        },
        Arc::new(move || Ok(events_for_loader.clone())),
    )
    .unwrap();

    // 1. /health
    let (status, _, body) = raw_http(proxy.port, "GET", "/health", &[]);
    assert_eq!(status, 200);
    let health: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["indexedEvents"], 2);

    // 2. /api/models/{repo} & /api/datasets/{repo}
    let (status, _, body) = raw_http(proxy.port, "GET", "/api/models/acme/test-qwen", &[]);
    assert_eq!(status, 200);
    let info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["id"], "acme/test-qwen");
    assert_eq!(info["sha"], rev);
    assert!(info["siblings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["rfilename"] == "weights/model.gguf" && s["lfs"]["sha256"] == good_sha));

    let (status, _, body) = raw_http(proxy.port, "GET", "/api/datasets/cais/mmlu", &[]);
    assert_eq!(status, 200);
    let ds_info: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ds_info["id"], "cais/mmlu");
    assert!(ds_info.get("modelId").is_none());

    // 3. /tree/main (shallow vs recursive)
    let (status, _, body) = raw_http(proxy.port, "GET", "/api/models/acme/test-qwen/tree/main", &[]);
    assert_eq!(status, 200);
    let shallow: Value = serde_json::from_slice(&body).unwrap();
    assert!(shallow
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["type"] == "directory" && e["path"] == "weights"));
    assert!(shallow
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["type"] == "file" && e["path"] == "config.json"));

    let (status, _, body) = raw_http(
        proxy.port,
        "GET",
        "/api/models/acme/test-qwen/tree/main?recursive=true",
        &[],
    );
    assert_eq!(status, 200);
    let rec: Value = serde_json::from_slice(&body).unwrap();
    assert!(rec
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["type"] == "file" && e["path"] == "weights/model.gguf"));

    // 4. HEAD returns metadata with ZERO webseed hits
    let hits_before = ws_srv.hits.load(Ordering::SeqCst);
    let (status, hdrs, body) = raw_http(
        proxy.port,
        "HEAD",
        "/acme/test-qwen/resolve/main/weights/model.gguf",
        &[],
    );
    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(
        hdrs.get("content-length").map(|s| s.as_str()),
        Some(good_bytes.len().to_string().as_str())
    );
    assert_eq!(hdrs.get("etag").map(|s| s.as_str()), Some(format!("\"{good_sha}\"").as_str()));
    assert_eq!(hdrs.get("x-repo-commit").map(|s| s.as_str()), Some(rev));
    assert_eq!(ws_srv.hits.load(Ordering::SeqCst), hits_before);

    // 5. GET downloads via webseed, verifies SHA-256, caches, and serves exact bytes
    let (status, hdrs, body) = raw_http(
        proxy.port,
        "GET",
        "/acme/test-qwen/resolve/main/weights/model.gguf",
        &[],
    );
    assert_eq!(status, 200);
    assert_eq!(hdrs.get("x-nostrface-source").map(|s| s.as_str()), Some("http"));
    assert_eq!(hdrs.get("x-nostrface-verified").map(|s| s.as_str()), Some("sha256"));
    assert_eq!(body, good_bytes);
    let hits_after_get = ws_srv.hits.load(Ordering::SeqCst);

    // 6. Second GET with Range serves 206 directly from verified cache (0 webseed hits!)
    let (status, hdrs, body) = raw_http(
        proxy.port,
        "GET",
        "/acme/test-qwen/resolve/main/weights/model.gguf",
        &[("Range", "bytes=10-19")],
    );
    assert_eq!(status, 206);
    assert_eq!(hdrs.get("x-nostrface-source").map(|s| s.as_str()), Some("cache"));
    assert_eq!(
        hdrs.get("content-range").map(|s| s.as_str()),
        Some(format!("bytes 10-19/{}", good_bytes.len()).as_str())
    );
    assert_eq!(body, b"abcdefghij");
    assert_eq!(ws_srv.hits.load(Ordering::SeqCst), hits_after_get);

    // Unsatisfiable range -> 416
    let (status, _, _) = raw_http(
        proxy.port,
        "GET",
        "/acme/test-qwen/resolve/main/weights/model.gguf",
        &[("Range", "bytes=500-600")],
    );
    assert_eq!(status, 416);

    // Dataset resolve endpoint
    let (status, hdrs, body) = raw_http(
        proxy.port,
        "GET",
        "/datasets/cais/mmlu/resolve/main/dev/test.parquet",
        &[],
    );
    assert_eq!(status, 200);
    assert_eq!(hdrs.get("x-nostrface-verified").map(|s| s.as_str()), Some("sha256"));
    assert_eq!(body, ds_bytes);

    // 7. Tampered bytes MUST return 502 and NEVER be cached on disk
    let (status, _, body) = raw_http(
        proxy.port,
        "GET",
        "/acme/test-qwen/resolve/main/tampered.bin",
        &[],
    );
    assert_eq!(status, 502);
    let bad: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(bad["error"], "DownloadVerificationError");
    assert!(bad["message"].as_str().unwrap().contains("SHA-256 mismatch"));
    assert!(
        !cache_dir.join("a".repeat(40)).join("tampered.bin").exists(),
        "corrupt bytes must NEVER be cached"
    );

    // 8. Security: path traversal -> 400, DNS rebinding -> 403, POST -> 405
    let (status, _, _) = raw_http(
        proxy.port,
        "GET",
        "/acme/test-qwen/resolve/main/%2e%2e/etc/passwd",
        &[],
    );
    assert_eq!(status, 400);

    let (status, _, _) = raw_http(proxy.port, "GET", "/health", &[("Host", "evil.example:8765")]);
    assert_eq!(status, 403);

    let (status, _, _) = raw_http(proxy.port, "POST", "/health", &[]);
    assert_eq!(status, 405);

    // 9. Unindexed repo falls back to upstream
    let (status, hdrs, body) = raw_http(proxy.port, "GET", "/api/models/unindexed/repo", &[]);
    assert_eq!(status, 200);
    assert_eq!(
        hdrs.get("x-nostrface-source").map(|s| s.as_str()),
        Some("upstream-hf")
    );
    let up_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(up_json["id"], "unindexed/repo");

    proxy.close();

    // 10. Strict --no-upstream returns 404 for unindexed repos
    let strict = start_hf_proxy_server(
        HfProxyOptions {
            port: 0,
            relays: vec![],
            cache_dir: Some(cache_dir),
            p2p: false,
            upstream_fallback: false,
            ..Default::default()
        },
        Arc::new(move || Ok(events.clone())),
    )
    .unwrap();
    let (status, _, _) = raw_http(strict.port, "GET", "/api/models/unindexed/repo", &[]);
    assert_eq!(status, 404);
    strict.close();

    assert_eq!(
        nf::hf_proxy::hf_endpoint_usage_hint("http://127.0.0.1:8765", false),
        "export HF_ENDPOINT=http://127.0.0.1:8765"
    );
    assert_eq!(
        nf::hf_proxy::hf_endpoint_usage_hint("http://127.0.0.1:8765", true),
        "$env:HF_ENDPOINT=\"http://127.0.0.1:8765\""
    );
}
