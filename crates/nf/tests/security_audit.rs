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

#[test]
fn p1_1_seed_enforces_author_allowlist_and_official_pubkey_precedence() {
    let trusted_sk = [0x11u8; 32];
    let attacker_sk = [0x99u8; 32];

    let mut trusted_ev = make_event(&trusted_sk, "acme/seeded", &"11".repeat(20), vec![]);
    trusted_ev.event.created_at = 1_700_000_100;

    let mut attacker_ev = make_event(&attacker_sk, "acme/seeded", &"22".repeat(20), vec![]);
    attacker_ev.event.created_at = 1_700_000_999; // newer than trusted!

    // 1. Explicit --author (hex) rejects attacker's newer event
    let picked = nf::seed::select_seed_event(
        vec![attacker_ev.clone(), trusted_ev.clone()],
        "acme/seeded",
        false,
        None,
        &[trusted_ev.event.pubkey.clone()],
    )
    .expect("trusted event must be selected");
    assert_eq!(picked.info_hash_hex, "11".repeat(20));

    // 2. Explicit --author (npub) rejects attacker's newer event
    let trusted_npub = nf::bech32::encode_npub(&trusted_ev.event.pubkey).unwrap();
    let picked_npub = nf::seed::select_seed_event(
        vec![attacker_ev.clone(), trusted_ev.clone()],
        "acme/seeded",
        false,
        None,
        &[trusted_npub],
    )
    .expect("npub author must match");
    assert_eq!(picked_npub.info_hash_hex, "11".repeat(20));

    // 3. Invalid --author fails closed (returns None instead of falling back to untrusted)
    let picked_invalid = nf::seed::select_seed_event(
        vec![attacker_ev.clone()],
        "acme/seeded",
        false,
        None,
        &["not-a-valid-pubkey".to_string()],
    );
    assert!(
        picked_invalid.is_none(),
        "invalid --author allowlist must fail closed"
    );

    // 4. Without --author, OFFICIAL_NOSTRFACE_PUBKEY beats a newer stranger event
    let mut official_ev = trusted_ev.clone();
    official_ev.event.pubkey = nf::download::OFFICIAL_NOSTRFACE_PUBKEY.to_string();
    official_ev.event.created_at = 1_700_000_050;
    let picked_official = nf::seed::select_seed_event(
        vec![attacker_ev, official_ev],
        "acme/seeded",
        false,
        None,
        &[],
    )
    .expect("official pubkey event must win");
    assert_eq!(picked_official.info_hash_hex, "11".repeat(20));
}

#[test]
fn p2_4_hf_proxy_blocks_at_ssrf_and_bounds_request_headers() {
    assert!(nf::hf_proxy::is_safe_proxy_request_target("/health"));
    assert!(nf::hf_proxy::is_safe_proxy_request_target(
        "/api/models/org/repo?foo=bar@baz"
    ));
    assert!(!nf::hf_proxy::is_safe_proxy_request_target("@evil.com/x"));
    assert!(!nf::hf_proxy::is_safe_proxy_request_target("/@evil.com/x"));
    assert!(!nf::hf_proxy::is_safe_proxy_request_target("//evil.com/x"));
    assert!(!nf::hf_proxy::is_safe_proxy_request_target(
        "http://evil.com/x"
    ));
    assert!(!nf::hf_proxy::is_safe_proxy_request_target(
        "/org/repo@evil.com/resolve/main/a.gguf"
    ));

    let tmp = std::env::temp_dir().join(format!("nf-rs-sec-ssrf-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let handle = nf::hf_proxy::start_hf_proxy_server(
        nf::hf_proxy::HfProxyOptions {
            port: 0,
            host: "127.0.0.1".into(),
            relays: vec![],
            cache_dir: Some(tmp.clone()),
            p2p: false,
            upstream_fallback: true,
            upstream_base: "http://127.0.0.1:1".into(),
            ..Default::default()
        },
        Arc::new(|| Ok(vec![])),
    )
    .expect("start proxy");

    let send_raw = |raw_req: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", handle.port)).unwrap();
        let _ = s.write_all(raw_req.as_bytes());
        let _ = s.flush();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    for bad_target in ["@evil.com/x", "/@evil.com/x", "//evil.com/x", "http://evil.com/x"] {
        let req = format!(
            "GET {bad_target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            handle.port
        );
        let resp = send_raw(&req);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "expected 400 for bad target {bad_target:?}, got: {resp}"
        );
    }

    // Oversized request line (> 8 KiB) rejected with 414
    let long_req = format!(
        "GET /{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        "a".repeat(9000),
        handle.port
    );
    let resp_long = send_raw(&long_req);
    assert!(
        resp_long.starts_with("HTTP/1.1 414"),
        "expected 414 for oversized request line, got: {resp_long}"
    );

    // Too many headers (> 64) rejected with 431
    let mut many_hdrs = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n", handle.port);
    for i in 0..70 {
        many_hdrs.push_str(&format!("X-H-{i}: v\r\n"));
    }
    many_hdrs.push_str("Connection: close\r\n\r\n");
    let resp_hdrs = send_raw(&many_hdrs);
    assert!(
        resp_hdrs.starts_with("HTTP/1.1 431"),
        "expected 431 for >64 headers, got: {resp_hdrs}"
    );

    handle.close();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p2_5_webseed_ssrf_guard_blocks_internal_and_non_http_urls() {
    let blocked = [
        "file:///etc/passwd",
        "ftp://example.com/model.gguf",
        "https://user:pass@huggingface.co/model.gguf",
        "http://localhost:8080/model.gguf",
        "http://sub.localhost/model.gguf",
        "http://printer.local/model.gguf",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8080/model.gguf",
        "http://127.1.2.3/model.gguf",
        "http://10.0.0.1/model.gguf",
        "http://172.16.0.1/model.gguf",
        "http://192.168.1.1/model.gguf",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/model.gguf",
        "http://[::1]:8080/model.gguf",
        "http://[fc00::1]/model.gguf",
        "http://[fe80::1]/model.gguf",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://2130706433/model.gguf",
        "http://0x7f000001/model.gguf",
    ];
    for url in blocked {
        assert!(
            nf::download::validate_webseed_url_with_loopback(url, false).is_err(),
            "expected webseed SSRF guard to block {url}"
        );
    }

    // Valid public IP / host URLs pass
    assert!(
        nf::download::validate_webseed_url_with_loopback(
            "https://93.184.216.34/model.gguf",
            false
        )
        .is_ok()
    );
    // Loopback allowed ONLY when explicitly opted in
    assert!(
        nf::download::validate_webseed_url_with_loopback(
            "http://127.0.0.1:8080/model.gguf",
            true
        )
        .is_ok()
    );
    // Private/link-local remain blocked even when loopback opt-in is enabled
    assert!(
        nf::download::validate_webseed_url_with_loopback(
            "http://169.254.169.254/latest/meta-data/",
            true
        )
        .is_err()
    );

    // End-to-end download_file_http refuses loopback by default without connecting
    let tmp = std::env::temp_dir().join(format!("nf-rs-ssrf-dl-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let err = match nf::download::download_file_http(
        "http://127.0.0.1:1/secret.bin",
        &tmp.join("secret.bin"),
        &"00".repeat(32),
    ) {
        Err(e) => e,
        Ok(_) => panic!("expected SSRF guard to refuse loopback webseed by default"),
    };
    assert!(err.contains("SSRF guard"), "expected SSRF guard error, got: {err}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p2_9_systemd_unit_escapes_control_chars_quotes_backslashes_and_dollars() {
    let args = vec![
        "/usr/local/bin/nf".to_string(),
        "pledge".to_string(),
        "--dir".to_string(),
        "/data/my \"quoted\"\\$HOME\nExecStartPost=/bin/evil\r".to_string(),
    ];
    let unit = nf::pledge::systemd_unit(&args);
    assert!(
        !unit.contains("\nExecStartPost="),
        "newline injection must not create new systemd directives:\n{unit}"
    );
    assert!(
        unit.contains(r#""/data/my \"quoted\"\\$$HOMEExecStartPost=/bin/evil""#),
        "expected properly escaped ExecStart token in:\n{unit}"
    );
}

#[test]
fn p2_10_nostr_proxy_override_does_not_mutate_process_env() {
    let before = std::env::var("NF_NOSTR_PROXY").ok();
    nf_core::relay::set_nostr_proxy_override(Some("socks5h://127.0.0.1:9050"));
    assert_eq!(
        nf_core::relay::effective_nostr_proxy().as_deref(),
        Some("socks5h://127.0.0.1:9050")
    );
    assert_eq!(
        std::env::var("NF_NOSTR_PROXY").ok(),
        before,
        "set_nostr_proxy_override must never mutate process environment"
    );
    nf_core::relay::set_nostr_proxy_override(None);
}
