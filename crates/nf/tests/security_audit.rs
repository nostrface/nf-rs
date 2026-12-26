use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nf_core::event::{finalize_event, EventTemplate};
use nf_core::nip35::{parse_model_event, ModelType, MODEL_EVENT_KIND};

fn make_event(
    sk: &[u8; 32],
    model_id: &str,
    info_hash: &str,
    extra_tags: Vec<Vec<String>>,
) -> nf_core::nip35::ParsedModelEvent {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut tags = vec![
        vec!["title".into(), "Security Test".into()],
        vec!["d".into(), model_id.into()],
        vec!["x".into(), info_hash.into()],
    ];
    tags.extend(extra_tags);
    let ev = finalize_event(
        &EventTemplate {
            kind: MODEL_EVENT_KIND,
            created_at: now,
            tags,
            content: String::new(),
        },
        sk,
    );
    parse_model_event(&ev).expect("valid test event")
}

#[test]
fn m1_is_hf_host_enforces_https_and_no_userinfo() {
    assert!(nf::download::is_hf_host(
        "https://huggingface.co/org/model/resolve/main/a.gguf"
    ));
    assert!(nf::download::is_hf_host(
        "https://hf.co/org/model/resolve/main/a.gguf"
    ));
    assert!(!nf::download::is_hf_host(
        "http://huggingface.co/org/model/resolve/main/a.gguf"
    ));
    assert!(!nf::download::is_hf_host(
        "https://huggingface.co:1@evil.example/a.gguf"
    ));
    assert!(!nf::download::is_hf_host(
        "https://huggingface.co.evil.example/a.gguf"
    ));
}

#[test]
fn m6_and_csrf_proxy_blocks_cross_site_origin_and_unhashed_files() {
    let sk = [0x22u8; 32];
    let ev = make_event(
        &sk,
        "acme/nohash",
        &"cc".repeat(20),
        vec![
            vec!["file".into(), "weights.gguf".into(), "5".into()],
            vec!["webseed".into(), "https://example.invalid/ws/".into()],
        ],
    );
    // L-4: verify npub1... decodes cleanly to lowercase 64-char hex pubkey
    let official_npub = "npub14w4hlvvr3fa2v88dkyuczpm9r2azrxmeckp4avx8pdv2vak5vapq8fyd3c";
    assert_eq!(
        nf::cross_seed::normalize_author_key(official_npub),
        nf::download::OFFICIAL_NOSTRFACE_PUBKEY
    );
    let picked = nf::hf_proxy::select_proxy_event(
        std::slice::from_ref(&ev),
        ModelType::Model,
        "acme/nohash",
        None,
        &[ev.event.pubkey.clone()],
    );
    assert!(picked.is_some(), "hex author must match");

    let tmp = std::env::temp_dir().join(format!("nf-rs-sec-proxy-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let ev_clone = ev.clone();
    let handle = nf::hf_proxy::start_hf_proxy_server(
        nf::hf_proxy::HfProxyOptions {
            port: 0,
            host: "127.0.0.1".into(),
            relays: vec![],
            cache_dir: Some(tmp.clone()),
            p2p: false,
            upstream_fallback: false,
            ..Default::default()
        },
        Arc::new(move || Ok(vec![ev_clone.clone()])),
    )
    .expect("start proxy");

    // 1. Cross-site Origin must return 403
    let mut s = TcpStream::connect(("127.0.0.1", handle.port)).unwrap();
    write!(
        s,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        handle.port
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "expected 403 for cross-site Origin, got: {resp}"
    );

    // 2. Unhashed file must be refused (never served on size-only match)
    let mut s2 = TcpStream::connect(("127.0.0.1", handle.port)).unwrap();
    write!(
        s2,
        "GET /acme/nohash/resolve/main/weights.gguf HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        handle.port
    )
    .unwrap();
    let mut resp2 = String::new();
    s2.read_to_string(&mut resp2).unwrap();
    assert!(
        !resp2.starts_with("HTTP/1.1 200"),
        "expected refusal for unhashed file, got: {resp2}"
    );
    assert!(
        resp2.contains("SHA-256"),
        "expected SHA-256 refusal body, got: {resp2}"
    );

    handle.close();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn l7_verify_fails_closed_on_no_hash_published() {
    let sk = [0x33u8; 32];
    let ev = make_event(
        &sk,
        "acme/nohash",
        &"dd".repeat(20),
        vec![vec!["file".into(), "weights.gguf".into(), "5".into()]],
    );
    let tmp = std::env::temp_dir().join(format!("nf-rs-sec-verify-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    std::fs::write(tmp.join("weights.gguf"), b"hello").unwrap();
    let ev_path = tmp.join("event.json");
    std::fs::write(&ev_path, serde_json::to_string(&ev.event).unwrap()).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    let code = nf::verify::run_verify(
        ev_path.to_str().unwrap(),
        tmp.to_str().unwrap(),
        &mut buf,
    )
    .expect("run_verify");
    assert_eq!(code, 1, "verify must exit 1 on noHashPublished");
    let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["summary"]["noHashPublished"], 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn audit_wave2_base_model_safetensors_and_safe_join() {
    let sk = [0x44u8; 32];
    let ev = make_event(
        &sk,
        "acme/derived",
        &"ee".repeat(20),
        vec![vec!["base_model".into(), "meta-llama/Llama-3.3-70B".into()]],
    );
    assert_eq!(
        ev.base_model.as_deref(),
        Some("meta-llama/Llama-3.3-70B")
    );

    // safe_join blocks ../ shard traversal (CLI-RS-01)
    let base = std::env::temp_dir();
    assert!(nf::download::safe_join(&base, "../escape.safetensors").is_none());

    // parse_safetensors_header rejects overlapping data_offsets and shape*dtype mismatch
    let mk_st = |hdr: &str| -> Vec<u8> {
        let hb = hdr.as_bytes();
        let mut out = Vec::with_capacity(8 + hb.len() + 32);
        out.extend_from_slice(&(hb.len() as u64).to_le_bytes());
        out.extend_from_slice(hb);
        out.resize(8 + hb.len() + 32, 0u8);
        out
    };
    let overlap = mk_st(
        r#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"b":{"dtype":"F32","shape":[4],"data_offsets":[8,24]}}"#,
    );
    assert!(nf_core::patch::parse_safetensors_header(&overlap).is_err());

    let shape_mismatch = mk_st(r#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,8]}}"#);
    assert!(nf_core::patch::parse_safetensors_header(&shape_mismatch).is_err());
}
