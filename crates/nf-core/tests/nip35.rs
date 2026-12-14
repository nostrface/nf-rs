//! Port of packages/core/test/nip35.test.ts.

use nf_core::event::{verify_event, Event, EventTemplate};
use nf_core::nip35::{
    build_model_tags, create_model_event, detect_formats, ipfs_gateway_urls, is_valid_ipfs_cid,
    parse_model_event, ModelFile, ModelPublishInput, ModelType,
};

const SK: [u8; 32] = [1u8; 32];

fn base_input() -> ModelPublishInput {
    ModelPublishInput {
        title: "Llama 3 70B".into(),
        model_id: "meta-llama/Llama-3-70B".into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: Some("b".repeat(64)),
        model_type: Some(ModelType::Model),
        revision: Some("abc123def456".into()),
        upstream: Some("https://huggingface.co/meta-llama/Llama-3-70B".into()),
        formats: vec!["gguf".into(), "safetensors".into()],
        total_size: Some(140_000_000_000),
        trackers: vec!["udp://tracker.example:1337/announce".into()],
        license: Some("llama3".into()),
        architecture: Some("llama".into()),
        quantization: Some("Q4_K_M".into()),
        params: Some("70B".into()),
        files: vec![
            ModelFile {
                name: "model-00001-of-00004.gguf".into(),
                size: 4_000_000_000,
                sha256: Some("c".repeat(64)),
                pieces_root: Some("d".repeat(64)),
            },
            ModelFile {
                name: "config.json".into(),
                size: 1024,
                sha256: Some("e".repeat(64)),
                pieces_root: None,
            },
        ],
        web_seeds: vec!["http://seed.example/x.gguf".into()],
        flat_web_seeds: vec!["https://huggingface.co/meta-llama/Llama-3-70B/resolve/abc123/".into()],
        categories: vec!["text-generation".into()],
        description: Some("A large language model".into()),
        seeders: Some(5),
        leechers: Some(2),
        created_at: Some(1_735_689_600),
        ..Default::default()
    }
}

#[test]
fn build_model_tags_includes_all_tags() {
    let tags = build_model_tags(&base_input()).unwrap();
    let has = |tag: &[&str]| tags.iter().any(|t| t.iter().map(|s| s.as_str()).collect::<Vec<_>>() == tag);
    assert!(has(&["title", "Llama 3 70B"]));
    assert!(has(&["t", "Llama 3 70B"]), "legacy title tag");
    assert!(has(&["d", "meta-llama/Llama-3-70B"]));
    assert!(has(&["x", &"a".repeat(40)]));
    assert!(has(&["i", &format!("btmh:1220{}", "b".repeat(64))]), "v2 infohash");
    assert!(has(&["type", "model"]));
    assert!(has(&["revision", "abc123def456"]));
    assert!(has(&["upstream", "https://huggingface.co/meta-llama/Llama-3-70B"]));
    assert!(has(&["format", "gguf"]));
    assert!(has(&["format", "safetensors"]));
    assert!(has(&["size", "140000000000"]));
    assert!(has(&["tracker", "udp://tracker.example:1337/announce"]));
    assert!(has(&["license", "llama3"]));
    assert!(has(&["architecture", "llama"]));
    assert!(has(&["quantization", "Q4_K_M"]));
    assert!(has(&["params", "70B"]));
    assert!(has(&["file", "model-00001-of-00004.gguf", "4000000000", &"d".repeat(64)]));
    assert!(has(&["file", "config.json", "1024"]), "file without pieces root");
    assert!(has(&["sha256", "model-00001-of-00004.gguf", &"c".repeat(64)]));
    assert!(has(&["webseed", "http://seed.example/x.gguf"]));
    assert!(has(&["webseed", "https://huggingface.co/meta-llama/Llama-3-70B/resolve/abc123/", "flat"]));
    assert!(has(&["category", "text-generation"]));
    assert!(has(&["seeders", "5"]));
    assert!(has(&["leechers", "2"]));
}

#[test]
fn invalid_infohash_errors() {
    let mut input = base_input();
    input.info_hash_hex = "xyz".into();
    assert!(build_model_tags(&input).is_err());
    let mut input = base_input();
    input.info_hash_v2_hex = Some("nope".into());
    assert!(build_model_tags(&input).is_err());
    let mut input = base_input();
    input.files[0].pieces_root = Some("1234".into());
    assert!(build_model_tags(&input).is_err());
}

#[test]
fn create_and_parse_roundtrip() {
    let input = base_input();
    let event = create_model_event(&input, &SK).unwrap();
    assert_eq!(event.kind, 2003);
    assert!(verify_event(&event));
    let parsed = parse_model_event(&event).unwrap();
    assert_eq!(parsed.title, "Llama 3 70B");
    assert_eq!(parsed.model_id, "meta-llama/Llama-3-70B");
    assert_eq!(parsed.info_hash_hex, "a".repeat(40));
    assert_eq!(parsed.info_hash_v2, Some("b".repeat(64)));
    assert_eq!(parsed.model_type, ModelType::Model);
    assert_eq!(parsed.revision.as_deref(), Some("abc123def456"));
    assert_eq!(parsed.upstream.as_deref(), Some("https://huggingface.co/meta-llama/Llama-3-70B"));
    assert_eq!(parsed.formats, vec!["gguf".to_string(), "safetensors".to_string()]);
    assert_eq!(parsed.total_size, 140_000_000_000);
    assert_eq!(parsed.trackers, vec!["udp://tracker.example:1337/announce".to_string()]);
    assert_eq!(parsed.license.as_deref(), Some("llama3"));
    assert_eq!(parsed.architecture.as_deref(), Some("llama"));
    assert_eq!(parsed.quantization.as_deref(), Some("Q4_K_M"));
    assert_eq!(parsed.params.as_deref(), Some("70B"));
    assert_eq!(parsed.files.len(), 2);
    assert_eq!(parsed.files[0].name, "model-00001-of-00004.gguf");
    assert_eq!(parsed.files[0].size, 4_000_000_000);
    assert_eq!(parsed.files[0].sha256.as_deref(), Some("c".repeat(64).as_str()));
    assert_eq!(parsed.files[0].pieces_root.as_deref(), Some("d".repeat(64).as_str()));
    assert!(parsed.web_seeds.contains(&"http://seed.example/x.gguf".to_string()));
    assert!(parsed.web_seed_entries.iter().any(|w| w.url == "https://huggingface.co/meta-llama/Llama-3-70B/resolve/abc123/" && w.flat));
    assert_eq!(parsed.categories, vec!["text-generation".to_string()]);
    assert_eq!(parsed.description, "A large language model");
}

#[test]
fn bad_signature_rejected() {
    let input = base_input();
    let mut event = create_model_event(&input, &SK).unwrap();
    event.content = "tampered".into();
    assert!(parse_model_event(&event).is_none());
    let mut event = create_model_event(&input, &SK).unwrap();
    event.sig = "00".repeat(64);
    assert!(parse_model_event(&event).is_none());
}

#[test]
fn wrong_kind_rejected() {
    let event = Event {
        id: "0".repeat(64),
        pubkey: "1".repeat(64),
        kind: 1,
        created_at: 1_735_689_600,
        tags: vec![],
        content: String::new(),
        sig: "0".repeat(128),
    };
    assert!(parse_model_event(&event).is_none());
}

#[test]
fn legacy_t_tag_title_fallback() {
    // event with only `t` (legacy) title
    let input = base_input();
    let mut tags = build_model_tags(&input).unwrap();
    tags.retain(|t| t[0] != "title");
    let event = nf_core::event::finalize_event(
        &EventTemplate {
            kind: 2003,
            created_at: 1_735_689_600,
            tags,
            content: input.description.clone().unwrap_or_default(),
        },
        &SK,
    );
    let parsed = parse_model_event(&event).unwrap();
    assert_eq!(parsed.title, "Llama 3 70B");
}

#[test]
fn total_size_summed_from_files_when_tag_missing() {
    let mut input = base_input();
    input.total_size = None;
    let event = create_model_event(&input, &SK).unwrap();
    let parsed = parse_model_event(&event).unwrap();
    assert_eq!(parsed.total_size, 4_000_000_000 + 1024);
}

#[test]
fn detect_formats_from_filenames() {
    let names = vec![
        "model.gguf".to_string(),
        "nested/weights.safetensors".to_string(),
        "README.md".to_string(),
        ".hidden".to_string(),
        "config.json".to_string(),
        "notes.txt".to_string(),
        "data.parquet".to_string(),
    ];
    let formats = detect_formats(&names, ModelType::Model);
    assert_eq!(formats, vec!["gguf".to_string(), "parquet".to_string(), "safetensors".to_string()]);

    let dataset_formats = detect_formats(&names, ModelType::Dataset);
    assert!(dataset_formats.contains(&"json".to_string()));
    assert!(dataset_formats.contains(&"text".to_string()));
}

#[test]
fn dataset_type_roundtrip() {
    let mut input = base_input();
    input.model_type = Some(ModelType::Dataset);
    let event = create_model_event(&input, &SK).unwrap();
    let parsed = parse_model_event(&event).unwrap();
    assert_eq!(parsed.model_type, ModelType::Dataset);
}

#[test]
fn ipfs_cid_validation_tags_and_gateway_urls() {
    let cid_v1 = "bafybeicmmuhtbhi6jntxg347rukzvlad7clu2w2xdn5pkwdtjnsjinsqva";
    let cid_v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    assert!(is_valid_ipfs_cid(cid_v1));
    assert!(is_valid_ipfs_cid(cid_v0));
    assert!(!is_valid_ipfs_cid("not-a-cid"));
    assert!(!is_valid_ipfs_cid("QmShort"));

    let mut input = base_input();
    input.ipfs_cids = vec![cid_v1.into(), cid_v1.into(), cid_v0.into()];
    let tags = build_model_tags(&input).unwrap();
    let ipfs_tags: Vec<&str> = tags
        .iter()
        .filter(|t| t[0] == "ipfs")
        .map(|t| t[1].as_str())
        .collect();
    assert_eq!(ipfs_tags, vec![cid_v1, cid_v0]);

    let ev = create_model_event(&input, &SK).unwrap();
    let parsed = parse_model_event(&ev).unwrap();
    assert_eq!(parsed.ipfs_cids, vec![cid_v1.to_string(), cid_v0.to_string()]);

    let mut bad = base_input();
    bad.ipfs_cids = vec!["invalid-cid".into()];
    assert!(build_model_tags(&bad).is_err());

    let urls = ipfs_gateway_urls(cid_v1, Some("weights/my model.gguf"), None);
    assert_eq!(urls.len(), 3);
    assert_eq!(
        urls[0],
        format!("https://ipfs.orbitor.dev/ipfs/{cid_v1}/weights/my%20model.gguf")
    );
    assert!(ipfs_gateway_urls("bad", None, None).is_empty());
}