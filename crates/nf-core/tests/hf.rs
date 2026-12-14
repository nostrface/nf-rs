//! Ports of the HF prefill semantics of apps/cli/src/hf.ts to nf-core-level
//! coverage (goal #7858): revision/upstream propagation, LFS sha256 into
//! files[], flat webseed URL construction, formats/totalSize aggregation and
//! gated/license/architecture/params passthrough.
//!
//! Fully offline: inline JSON fixtures plus one mocked 127.0.0.1 HTTP server
//! for `fetch_hf_repo`. No Hugging Face, relays, trackers or DHT are contacted.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use nf_core::hf::{
    detect_license, fetch_hf_repo, format_params, hf_resolve_base, hf_upstream_url, merge_hf_tree,
    next_link, parse_hf_repo_api, parse_hf_tree, to_publish_input, HfFile, HfImportOptions,
    HfRepoType,
};

fn opts_model(endpoint: &str) -> HfImportOptions {
    HfImportOptions {
        repo_type: Some(HfRepoType::Model),
        endpoint: Some(endpoint.into()),
        ..Default::default()
    }
}

fn repo_fixture() -> Value {
    json!({
        "id": "org/test-model",
        "modelId": "org/test-model",
        "sha": "A".repeat(40),
        "pipeline_tag": "text-generation",
        "tags": ["transformers", "license:apache-2.0", "llama"],
        "config": {"architectures": ["LlamaForCausalLM"], "model_type": "llama"},
        "safetensors": {"parameters": {"total": 70_000_000_000u64}},
        "siblings": [
            {"rfilename": "model.gguf", "size": 1024},
            {"rfilename": "tokenizer.json", "size": 256},
            {"rfilename": "README.md"}
        ],
        "gated": "auto"
    })
}

// ---- revision parsing and upstream propagation ----

#[test]
fn hf_repo_api_parses_revision_and_upstream() {
    // sha (hex40, uppercase) is lowercased into revision; upstream and webSeed
    // are pinned to it, matching hf.ts parseHfRepoApi.
    let imp = parse_hf_repo_api(&repo_fixture(), &opts_model("http://127.0.0.1:9")).unwrap();
    assert_eq!(imp.revision.as_deref(), Some(&"a".repeat(40).to_string()[..]));
    assert_eq!(imp.upstream, "http://127.0.0.1:9/org/test-model");
    assert_eq!(
        imp.web_seed.as_deref(),
        Some(format!("http://127.0.0.1:9/org/test-model/resolve/{a}/", a = "a".repeat(40)).as_str())
    );
    assert_eq!(imp.title, "org/test-model (text-generation)");
    assert_eq!(imp.source, "huggingface.co");
    // revision propagates into the kind-2003 publish input (hf.ts parity)
    let input = to_publish_input(&imp, None, None);
    assert_eq!(input.revision.as_deref(), Some(&"a".repeat(40)[..]));
    assert_eq!(input.upstream.as_deref(), Some("http://127.0.0.1:9/org/test-model"));
    assert_eq!(input.flat_web_seeds.len(), 1);
    assert_eq!(input.flat_web_seeds[0], imp.web_seed.clone().unwrap());
    assert!(input.web_seeds.is_empty(), "HF uses flat web seeds only");
}

#[test]
fn hf_repo_api_rejects_non_hex_sha() {
    // a non-hex40 `sha` must not become a revision (hf.ts /^[0-9a-f]{40}$/i)
    let mut body = repo_fixture();
    body["sha"] = json!("not-a-sha");
    let imp = parse_hf_repo_api(&body, &opts_model("http://127.0.0.1:9")).unwrap();
    assert!(imp.revision.is_none());
    assert!(imp.web_seed.is_none());

    // non-object body is rejected
    assert!(parse_hf_repo_api(&json!([1, 2]), &opts_model("http://127.0.0.1:9")).is_err());
    // no id anywhere and no fallback → error
    let no_id = json!({"pipeline_tag": "text-generation"});
    let err = parse_hf_repo_api(&no_id, &opts_model("http://127.0.0.1:9")).unwrap_err();
    assert!(err.contains("response has no model id"), "{err}");
    // fallback_id is used when the response has no id (fetch path)
    let imp = parse_hf_repo_api(&no_id, &HfImportOptions {
        fallback_id: Some("org/fallback".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(imp.model_id, "org/fallback");
}

// ---- LFS sha256 carried into files[] ----

#[test]
fn hf_tree_parses_lfs_sha256_and_git_oid() {
    let sha = "f".repeat(64);
    let oid = "E".repeat(40);
    let tree = json!([
        {
            "type": "file",
            "path": "model.gguf",
            "size": 10,
            "oid": oid,
            "lfs": {"oid": format!("sha256:{sha}"), "size": 2048}
        },
        {"type": "directory", "path": "sub", "size": 0},
        {"type": "file", "path": "config.json"}
    ]);
    let files = parse_hf_tree(&tree).unwrap();
    assert_eq!(files.len(), 2, "directories skipped");
    let f = &files[0];
    assert_eq!(f.name, "model.gguf");
    assert_eq!(f.sha256.as_deref(), Some(&sha[..]), "lfs.oid sha256: prefix stripped");
    assert_eq!(f.git_oid.as_deref(), Some(&"e".repeat(40)[..]), "git oid lowercased");
    assert_eq!(f.size, Some(2048), "lfs.size overrides size");
    assert!(files[1].sha256.is_none() && files[1].size.is_none(), "missing size stays None");

    // non-array tree → error (hf.ts parseHfTree)
    assert!(parse_hf_tree(&json!({"type": "file"})).is_err());
}

// ---- flat webseed URL construction ----

#[test]
fn hf_flat_webseed_url_construction() {
    assert_eq!(
        hf_upstream_url("org/model", HfRepoType::Model, "https://huggingface.co"),
        "https://huggingface.co/org/model"
    );
    assert_eq!(
        hf_upstream_url("org/data", HfRepoType::Dataset, "https://huggingface.co"),
        "https://huggingface.co/datasets/org/data"
    );
    // flat resolve base is pinned to the revision and ends in a slash
    assert_eq!(
        hf_resolve_base("org/model", "abc123", HfRepoType::Model, "https://huggingface.co"),
        "https://huggingface.co/org/model/resolve/abc123/"
    );
    // revision is percent-encoded like encodeURIComponent
    assert_eq!(
        hf_resolve_base("org/model", "a b/c", HfRepoType::Model, "https://huggingface.co"),
        "https://huggingface.co/org/model/resolve/a%20b%2Fc/"
    );
    // dataset prefix in the resolve URL too
    assert_eq!(
        hf_resolve_base("org/data", "deadbeef", HfRepoType::Dataset, "http://127.0.0.1:8080"),
        "http://127.0.0.1:8080/datasets/org/data/resolve/deadbeef/"
    );
}

// ---- formats / totalSize aggregation ----

#[test]
fn hf_formats_and_total_size_aggregation() {
    let imp = parse_hf_repo_api(&repo_fixture(), &opts_model("http://127.0.0.1:9")).unwrap();
    // siblings sizes (README.md without size contributes nothing); for models,
    // metadata-ish formats (json/txt/archives/tables) are ignored per detect_formats
    assert_eq!(imp.total_size, 1024 + 256);
    assert_eq!(imp.formats, vec!["gguf".to_string()], "json is dataset-only for models");

    // merge replaces the siblings list, recomputes totals and formats
    let tree_files = vec![
        HfFile { name: "z.gguf".into(), size: Some(4096), sha256: Some("b".repeat(64)), git_oid: None },
        HfFile { name: "a.safetensors".into(), size: Some(128), sha256: None, git_oid: None },
    ];
    let merged = merge_hf_tree(imp, tree_files);
    let names: Vec<&str> = merged.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["a.safetensors", "z.gguf"], "sorted by name");
    assert_eq!(merged.total_size, 4096 + 128);
    assert_eq!(merged.formats, vec!["gguf".to_string(), "safetensors".to_string()], "detect_formats sorts");
    // LFS sha256 reaches the publish input files[]
    let input = to_publish_input(&merged, None, None);
    let z = input.files.iter().find(|f| f.name == "z.gguf").unwrap();
    assert_eq!(z.sha256.as_deref(), Some(&"b".repeat(64)[..]));
    assert_eq!(z.size, 4096);
    assert_eq!(input.total_size, Some(4224));
}

#[test]
fn hf_publish_input_drops_zero_size_and_empty_total() {
    // zero/unknown-size files never enter the event (hf.ts/to_publish_input)
    let imp = parse_hf_repo_api(&repo_fixture(), &opts_model("http://127.0.0.1:9")).unwrap();
    let input = to_publish_input(&imp, Some("desc".into()), Some(1_700_000_000));
    assert_eq!(input.files.len(), 2);
    assert!(input.files.iter().all(|f| f.size > 0));
    assert_eq!(input.description.as_deref(), Some("desc"));
    assert_eq!(input.created_at, Some(1_700_000_000));

    let no_files = parse_hf_repo_api(&json!({"id": "org/empty"}), &opts_model("http://127.0.0.1:9")).unwrap();
    let input = to_publish_input(&no_files, None, None);
    assert_eq!(input.total_size, None, "total_size omitted when 0");
}

// ---- gated / license / architecture / params passthrough ----

#[test]
fn hf_gated_license_architecture_params_passthrough() {
    let imp = parse_hf_repo_api(&repo_fixture(), &opts_model("http://127.0.0.1:9")).unwrap();
    assert!(imp.gated, "gated: \"auto\" is truthy");
    assert_eq!(imp.license.as_deref(), Some("apache-2.0"));
    assert_eq!(imp.architecture.as_deref(), Some("llamaforcausallm"), "config.architectures[0] lowercased");
    assert_eq!(imp.params.as_deref(), Some("70B"));
    let input = to_publish_input(&imp, None, None);
    assert_eq!(input.license.as_deref(), Some("apache-2.0"));
    assert_eq!(input.architecture.as_deref(), Some("llamaforcausallm"));
    assert_eq!(input.params.as_deref(), Some("70B"));

    // gated === false stays false (hf.ts: o.gated !== undefined && o.gated !== false)
    let mut body = repo_fixture();
    body["gated"] = json!(false);
    assert!(!parse_hf_repo_api(&body, &opts_model("http://127.0.0.1:9")).unwrap().gated);

    // architecture falls back to config.model_type; cardData license as array
    let mut body = repo_fixture();
    body["config"] = json!({"model_type": "GPT2"});
    body["tags"] = json!(["transformers"]);
    body["cardData"] = json!({"license": ["MIT", "other"]});
    let imp = parse_hf_repo_api(&body, &opts_model("http://127.0.0.1:9")).unwrap();
    assert_eq!(imp.architecture.as_deref(), Some("gpt2"));
    assert_eq!(imp.license.as_deref(), Some("mit"));

    // datasets skip architecture/params (model-only fields in hf.ts)
    let imp = parse_hf_repo_api(
        &json!({"id": "org/data", "config": {"model_type": "llama"}, "safetensors": {"parameters": {"total": 1e9}},
                 "cardData": {"pretty_name": "My Data"}}),
        &HfImportOptions { repo_type: Some(HfRepoType::Dataset), endpoint: Some("http://127.0.0.1:9".into()), ..Default::default() },
    )
    .unwrap();
    assert!(imp.architecture.is_none() && imp.params.is_none());
    assert_eq!(imp.title, "My Data");
}

#[test]
fn hf_license_and_params_helpers() {
    // license: tag wins; bare SPDX-ish tags second
    assert_eq!(detect_license(&["license:Apache-2.0".into()]).as_deref(), Some("apache-2.0"));
    assert_eq!(detect_license(&["MIT".into()]).as_deref(), Some("mit"));
    assert_eq!(detect_license(&["cc-by-sa-4.0".into()]).as_deref(), Some("cc-by-sa-4.0"));
    assert_eq!(detect_license(&["not-a-license".into(), "transformers".into()]), None);
    // non-SPDX-shaped license: prefixes rejected
    assert_eq!(detect_license(&["license:custom!!".into()]), None);
    assert_eq!(detect_license(&["apache-".into()]), None);

    // format_params units (hf.ts formatParams/trimNum)
    assert_eq!(format_params(Some(70e9)), Some("70B".into()));
    assert_eq!(format_params(Some(1.5e9)), Some("1.5B".into()));
    assert_eq!(format_params(Some(8e6)), Some("8M".into()));
    assert_eq!(format_params(Some(7e3)), Some("7K".into()));
    assert_eq!(format_params(Some(512.0)), Some("512".into()));
    assert_eq!(format_params(Some(0.0)), None);
    assert_eq!(format_params(None), None);
}

#[test]
fn hf_next_link_header() {
    assert_eq!(
        next_link(Some(r#"<https://hf.example/api/tree/x?cursor=2>; rel="next""#)).as_deref(),
        Some("https://hf.example/api/tree/x?cursor=2")
    );
    // multiple links, next among them; unquoted rel
    assert_eq!(
        next_link(Some(r#"<https://hf.example/a>; rel="prev", <https://hf.example/b>; rel=next"#)).as_deref(),
        Some("https://hf.example/b")
    );
    assert_eq!(next_link(Some(r#"<https://hf.example/a>; rel="prev""#)), None);
    assert_eq!(next_link(None), None);
}

// ---- fetch_hf_repo against a mocked local HTTP server (no network) ----

/// Serves two pages of tree entries with a Link header and records requests.
#[test]
fn hf_fetch_repo_local_fixture_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    let repo = json!({"id": "org/test-model", "sha": "a".repeat(40), "tags": ["license:mit"]});
    let page1 = json!([
        {"type": "file", "path": "b.gguf", "size": 1, "lfs": {"oid": format!("sha256:{}", "b".repeat(64)), "size": 4096}}
    ]);
    let page2 = json!([
        {"type": "file", "path": "a.safetensors", "size": 8, "lfs": {"oid": format!("sha256:{}", "c".repeat(64)), "size": 1024}}
    ]);

    thread::spawn(move || {
        for stream in listener.incoming().take(3) {
            let mut stream = stream.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            let auth = req
                .lines()
                .find(|l| l.to_lowercase().starts_with("authorization:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_string());
            tx.send((path.clone(), auth)).unwrap();
            let (status, link, body) = if path.starts_with("/api/models/") && !path.contains("/tree/") {
                (200, None, repo.to_string())
            } else if path.contains("cursor=2") {
                (200, None, page2.to_string())
            } else {
                (
                    200,
                    Some(format!("<http://127.0.0.1:{port}{path}&cursor=2>; rel=\"next\"")),
                    page1.to_string(),
                )
            };
            let mut resp = format!("HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n");
            if let Some(l) = link {
                resp.push_str(&format!("Link: {l}\r\n"));
            }
            resp.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(body.as_bytes()).unwrap();
        }
    });

    let imp = fetch_hf_repo(
        "org/test-model",
        &HfImportOptions {
            repo_type: Some(HfRepoType::Model),
            endpoint: Some(format!("http://127.0.0.1:{port}")),
            token: Some("fixture-token".into()),
            timeout_ms: Some(5_000),
            ..Default::default()
        },
    )
    .unwrap();

    // revision + flat webseed pinned to the sha from the API
    assert_eq!(imp.revision.as_deref(), Some(&"a".repeat(40)[..]));
    assert_eq!(
        imp.web_seed.as_deref(),
        Some(format!("http://127.0.0.1:{port}/org/test-model/resolve/{a}/", a = "a".repeat(40)).as_str())
    );
    // both tree pages merged, sorted, with LFS sha256 and recomputed totals
    let names: Vec<&str> = imp.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["a.safetensors", "b.gguf"]);
    assert_eq!(imp.total_size, 1024 + 4096);
    assert_eq!(imp.files[1].sha256.as_deref(), Some(&"b".repeat(64)[..]));
    assert_eq!(imp.license.as_deref(), Some("mit"));

    // the fixture server saw repo info + two tree pages, with the bearer token
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(rx.recv_timeout(Duration::from_secs(5)).unwrap());
    }
    assert!(seen.iter().any(|(p, _)| p == "/api/models/org/test-model"));
    assert!(seen.iter().any(|(p, _)| {
        p.starts_with(&format!("/api/models/org/test-model/tree/{a}?recursive=true", a = "a".repeat(40)))
    }), "tree pinned to the repo sha: {:?}", seen.iter().map(|(p, _)| p).collect::<Vec<_>>());
    assert!(seen.iter().any(|(p, _)| p.contains("cursor=2")));
    assert!(seen.iter().all(|(_, a)| a.as_deref() == Some("Bearer fixture-token")));

    // invalid repo id is rejected before any connection
    let err = fetch_hf_repo(
        "bad id/../..",
        &HfImportOptions { endpoint: Some(format!("http://127.0.0.1:{port}")), ..Default::default() },
    )
    .unwrap_err();
    assert!(err.contains("invalid model id"), "{err}");
}