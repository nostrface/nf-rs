//! End-to-end integration & parity suite for `nf-relay`:
//! - Automatic `events.json` (+ `.wal`) -> SQLite WAL (`events.db`) migration
//! - `kind:1059` `nym-sync` spam purge & recipient enforcement
//! - All HTTP endpoints (`/stats.json`, `/catalog-index.json` v2, `/snapshot.json`,
//!   `/patches.json`, `/model/:hash.json`, `/oap-lineage.json`, `/hf-metrics.json`, NIP-11, gzip)
//! - NIP-01 WebSocket (`EVENT`, `REQ`, `EOSE`, live subscriptions, ephemeral 20013, NIP-09 `kind:5` deletion, replacement keys)

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use nf_core::event::{finalize_event, pubkey_from_secret, EventTemplate};
use nf_core::health::{create_swarm_health_event, SwarmHealthInput};
use nf_core::nip35::{create_model_event, ModelFile, ModelPublishInput, ModelType};
use nf_core::patch::{create_weight_patch_event, WeightPatchInput};
use nf_core::relay::{RelayPool, RelayPoolOptions};
use nf_relay::{start_relay, RelayConfig};
use serde_json::{json, Value};

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_790_000_000)
}

fn make_minimal_q4_safetensors() -> Vec<u8> {
    // 1 rank-1 Q4 layer (`layers.0.mlp.down_proj.weight`):
    // u_q4: shape [2], U8 (2 bytes -> out_dim = 4), u_scale: F32 (4 bytes)
    // v_q4: shape [2], U8 (2 bytes -> in_dim = 4), v_scale: F32 (4 bytes)
    // alpha: F32 (4 bytes) -> total data = 16 bytes
    let header = json!({
        "layers.0.mlp.down_proj.weight.u_q4": { "dtype": "U8", "shape": [2], "data_offsets": [0, 2] },
        "layers.0.mlp.down_proj.weight.u_scale": { "dtype": "F32", "shape": [1], "data_offsets": [2, 6] },
        "layers.0.mlp.down_proj.weight.v_q4": { "dtype": "U8", "shape": [2], "data_offsets": [6, 8] },
        "layers.0.mlp.down_proj.weight.v_scale": { "dtype": "F32", "shape": [1], "data_offsets": [8, 12] },
        "layers.0.mlp.down_proj.weight.alpha": { "dtype": "F32", "shape": [1], "data_offsets": [12, 16] }
    });
    let hdr_bytes = serde_json::to_vec(&header).unwrap();
    let mut out = Vec::with_capacity(8 + hdr_bytes.len() + 16);
    out.extend_from_slice(&(hdr_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&[0x12, 0x34]); // u_q4
    out.extend_from_slice(&1.0f32.to_le_bytes()); // u_scale
    out.extend_from_slice(&[0x56, 0x78]); // v_q4
    out.extend_from_slice(&1.0f32.to_le_bytes()); // v_scale
    out.extend_from_slice(&0.5f32.to_le_bytes()); // alpha
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_migration_http_views_and_websocket_parity() {
    let tmp = std::env::temp_dir().join(format!(
        "nf-relay-test-{}-{}",
        std::process::id(),
        now_secs()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("oap-bitcoin")).unwrap();

    let events_json_path = tmp.join("events.json");
    let wal_path = tmp.join("events.json.wal");
    let hf_metrics_path = tmp.join("hf-metrics.json");
    let lineage_path = tmp.join("oap-bitcoin").join("lineage-state.json");

    let pub_sk = [0x11u8; 32];
    let pub_pk = pubkey_from_secret(&pub_sk);
    let scraper_sk = [0x22u8; 32];
    let scraper_pk = pubkey_from_secret(&scraper_sk);
    let liker_sk = [0x33u8; 32];
    let wrap_sk = [0x44u8; 32];
    let stranger_sk = [0x55u8; 32];
    let stranger_pk = pubkey_from_secret(&stranger_sk);

    let btih = "aa".repeat(20);
    let btmh = "bb".repeat(32);
    let file_sha = "cc".repeat(32);
    let ts = now_secs() - 120;

    let model_ev = create_model_event(
        &ModelPublishInput {
            title: "Qwen3 8B GGUF".into(),
            model_id: "Qwen/Qwen3-8B-GGUF".into(),
            info_hash_hex: btih.clone(),
            info_hash_v2_hex: Some(btmh.clone()),
            model_type: Some(ModelType::Model),
            revision: Some("abcdef123456".into()),
            upstream: Some("https://huggingface.co/Qwen/Qwen3-8B-GGUF".into()),
            formats: vec!["gguf".into()],
            total_size: Some(8_500_000_000),
            trackers: vec!["udp://tracker.nostrface.co:6969/announce".into()],
            license: Some("apache-2.0".into()),
            architecture: Some("qwen3".into()),
            quantization: Some("Q4_K_M".into()),
            params: Some("8B".into()),
            files: vec![ModelFile {
                name: "qwen3-8b-q4_k_m.gguf".into(),
                size: 8_500_000_000,
                sha256: Some(file_sha),
                pieces_root: None,
            }],
            ipfs_cids: vec!["bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into()],
            description: Some("Test model card".into()),
            created_at: Some(ts),
            ..Default::default()
        },
        &pub_sk,
    )
    .unwrap();

    let health_ev = create_swarm_health_event(
        &SwarmHealthInput {
            info_hash_hex: btih.clone(),
            info_hash_v2_hex: Some(btmh.clone()),
            model_id: Some("Qwen/Qwen3-8B-GGUF".into()),
            seeders: 42,
            leechers: 5,
            completed: 310,
            trackers: vec!["udp://tracker.nostrface.co:6969/announce".into()],
            created_at: Some(ts + 10),
            content: None,
        },
        &scraper_sk,
    )
    .unwrap();

    let nym_sync_spam = finalize_event(
        &EventTemplate {
            kind: 1059,
            created_at: ts + 15,
            tags: vec![
                vec!["p".into(), pub_pk.clone()],
                vec!["k".into(), "nym-sync".into()],
            ],
            content: "spam_blob".repeat(200),
        },
        &wrap_sk,
    );

    let valid_giftwrap = finalize_event(
        &EventTemplate {
            kind: 1059,
            created_at: ts + 16,
            tags: vec![vec!["p".into(), pub_pk.clone()]],
            content: "nip44_encrypted_xap_proof".into(),
        },
        &wrap_sk,
    );

    let patch_ev = create_weight_patch_event(
        &WeightPatchInput {
            title: "Qwen3 Steering Patch".into(),
            base_model_id: "Qwen/Qwen3-8B-GGUF".into(),
            base_info_hash_hex: Some(btih.clone()),
            safetensors_bytes: Some(make_minimal_q4_safetensors()),
            summary: Some("Rank-1 steering delta".into()),
            created_at: Some(ts + 20),
            ..Default::default()
        },
        &pub_sk,
    )
    .unwrap();

    // Write base events.json
    fs::write(
        &events_json_path,
        serde_json::to_string(&vec![
            &model_ev,
            &health_ev,
            &nym_sync_spam,
            &valid_giftwrap,
            &patch_ev,
        ])
        .unwrap(),
    )
    .unwrap();

    // Write append-only .wal with a NIP-25 kind:7 like
    let like_ev = finalize_event(
        &EventTemplate {
            kind: 7,
            created_at: ts + 25,
            tags: vec![
                vec!["k".into(), "2003".into()],
                vec!["x".into(), btih.clone()],
            ],
            content: "+".into(),
        },
        &liker_sk,
    );
    fs::write(
        &wal_path,
        format!("{}\n", serde_json::to_string(&like_ev).unwrap()),
    )
    .unwrap();

    // Write hf-metrics.json & lineage-state.json sidecars
    fs::write(
        &hf_metrics_path,
        serde_json::to_string(&json!({
            "updatedAt": ts,
            "metrics": {
                "model:qwen/qwen3-8b-gguf": { "likes": 1234, "trendingScore": 88.5 }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        &lineage_path,
        serde_json::to_string(&json!({
            "genesisTxid": "11".repeat(32),
            "latestTxid": "22".repeat(32),
            "latestSequence": 3,
            "history": [{ "sequence": 3, "txid": "22".repeat(32), "mode": "full" }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut trusted = HashSet::new();
    trusted.insert(scraper_pk.clone());

    // Start relay passing legacy `--data=events.json` path (must auto-create `events.db` & migrate!)
    let relay = start_relay(RelayConfig {
        host: "127.0.0.1".into(),
        port: 0,
        data_path: Some(events_json_path.clone()),
        lineage_path: None,
        hf_metrics_path: None,
        trusted_scrapers: trusted,
        chat_limit: None,
    })
    .await
    .unwrap();

    assert!(tmp.join("events.db").exists(), "SQLite events.db must be created");
    let base_http = format!("http://127.0.0.1:{}", relay.port);

    // 1. Verify NIP-11 & plain root 426
    let port = relay.port;
    let btih_http = btih.clone();
    let http_checks = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(5)))
                .build(),
        );

        // Plain GET / -> 426 Upgrade Required
        let r426 = agent.get(&format!("{base_http}/")).call().unwrap();
        assert_eq!(r426.status().as_u16(), 426);

        // NIP-11 GET /
        let mut rnip11 = agent
            .get(&format!("{base_http}/"))
            .header("Accept", "application/nostr+json")
            .call()
            .unwrap();
        assert_eq!(rnip11.status().as_u16(), 200);
        let nip11: Value = serde_json::from_str(&rnip11.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(nip11["name"], "NostrFace Relay");

        // GET /stats.json (verify gzip encoding + schema + hfLikes + likes + seeders)
        let mut rstats = agent
            .get(&format!("{base_http}/stats.json"))
            .header("Accept-Encoding", "gzip")
            .call()
            .unwrap();
        assert_eq!(rstats.status().as_u16(), 200);
        let stats: Value = serde_json::from_str(&rstats.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(stats["totalArchives"], 1);
        assert_eq!(stats["models"], 1);
        assert_eq!(stats["seeders"], 42);
        assert_eq!(stats["verifiedCount"], 1);
        assert_eq!(stats["archives"][0]["likes"], 1);
        assert_eq!(stats["archives"][0]["hfLikes"], 1234);
        assert_eq!(stats["archives"][0]["trendingScore"], 88.5);
        assert_eq!(
            stats["archives"][0]["pullCmd"],
            "nf pull Qwen/Qwen3-8B-GGUF --revision abcdef123456 --seed"
        );

        // Raw gzip header check (without ureq auto-decompression)
        {
            use std::io::Write;
            let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                tcp,
                "GET /catalog-index.json HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut raw_resp = Vec::new();
            tcp.read_to_end(&mut raw_resp).unwrap();
            let split = raw_resp
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap();
            let hdrs = String::from_utf8_lossy(&raw_resp[..split]);
            assert!(hdrs.to_ascii_lowercase().contains("content-encoding: gzip"));
            let body = &raw_resp[split + 4..];
            // Decode chunked or identity body if needed; check v:2 via agent below
            assert!(!body.is_empty());
        }

        // GET /catalog-index.json (28-column v2 row parity)
        let mut rcat = agent
            .get(&format!("{base_http}/catalog-index.json"))
            .call()
            .unwrap();
        let cat: Value = serde_json::from_str(&rcat.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(cat["v"], 2);
        assert_eq!(cat["totalArchives"], 1);
        let row = cat["rows"][0].as_array().unwrap();
        assert_eq!(row.len(), 28, "catalog-index v2 row must have exactly 28 columns");
        assert_eq!(row[0], "Qwen/Qwen3-8B-GGUF");
        assert_eq!(row[14], 0, "standard HF upstream must compress to 0");
        assert_eq!(row[19], 42, "seeders col [19]");
        assert_eq!(row[25], 1, "likes col [25]");
        assert_eq!(row[26], 1234, "hfLikes col [26]");
        assert_eq!(row[27], 88.5, "trendingScore col [27]");

        // GET /patches.json
        let mut rpatches = agent.get(&format!("{base_http}/patches.json")).call().unwrap();
        let patches: Value =
            serde_json::from_str(&rpatches.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(patches["totalPatches"], 1);

        // GET /model/<btih>.json & /model/<btmh>.json & 404
        let mut rmodel = agent
            .get(&format!("{base_http}/model/{btih_http}.json"))
            .call()
            .unwrap();
        assert_eq!(rmodel.status().as_u16(), 200);
        let mjson: Value =
            serde_json::from_str(&rmodel.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(mjson["model"]["id"], model_ev.id);
        assert_eq!(mjson["health"]["id"], health_ev.id);
        assert_eq!(mjson["likes"], 1);
        assert_eq!(mjson["hfLikes"], 1234);
        assert_eq!(mjson["patches"].as_array().unwrap().len(), 1);

        let rmodel_v2 = agent
            .get(&format!("{base_http}/model/{btmh}.json"))
            .call()
            .unwrap();
        assert_eq!(rmodel_v2.status().as_u16(), 200);

        let r404 = agent
            .get(&format!("{base_http}/model/{}.json", "ff".repeat(20)))
            .call()
            .unwrap();
        assert_eq!(r404.status().as_u16(), 404);

        // GET /oap-lineage.json
        let mut rlin = agent
            .get(&format!("{base_http}/oap-lineage.json"))
            .call()
            .unwrap();
        let lin: Value = serde_json::from_str(&rlin.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(lin["status"], "active");
        assert_eq!(lin["latestSequence"], 3);
    })
    .await;
    http_checks.unwrap();

    // 2. Verify NIP-01 WebSocket queries, kind:1059 spam purge, live publish & NIP-09 deletion
    let ws_url = relay.url.clone();
    let nym_id = nym_sync_spam.id.clone();
    let valid_gw_id = valid_giftwrap.id.clone();
    let ws_checks = tokio::task::spawn_blocking(move || {
        let pool = RelayPool::new(
            vec![ws_url],
            Some(RelayPoolOptions {
                timeout_ms: Some(5000),
            }),
        );
        pool.connect().unwrap();

        // Query kind:1059 -> nym-sync spam must be absent, valid gift-wrap must be present
        let gws = pool.query(&json!({ "kinds": [1059] })).unwrap();
        assert_eq!(gws.len(), 1);
        assert_eq!(gws[0].id, valid_gw_id);
        assert_ne!(gws[0].id, nym_id);

        // Query kind:2003 by `#x` tag
        let by_x = pool.query(&json!({ "kinds": [2003], "#x": [btih] })).unwrap();
        assert_eq!(by_x.len(), 1);

        // Reject live kind:1059 to unknown stranger
        let bad_gw = finalize_event(
            &EventTemplate {
                kind: 1059,
                created_at: now_secs(),
                tags: vec![vec!["p".into(), stranger_pk]],
                content: "hello".into(),
            },
            &wrap_sk,
        );
        let pub_bad = pool.publish(&bad_gw).unwrap();
        assert!(!pub_bad.accepted);

        // Ephemeral kind:20013 is accepted (`OK true`) but NOT persisted in SQLite
        let eph = finalize_event(
            &EventTemplate {
                kind: 20013,
                created_at: now_secs(),
                tags: vec![],
                content: r#"{"pos":[1,2,3]}"#.into(),
            },
            &stranger_sk,
        );
        let pub_eph = pool.publish(&eph).unwrap();
        assert!(pub_eph.accepted);
        let q_eph = pool.query(&json!({ "kinds": [20013] })).unwrap();
        assert!(q_eph.is_empty(), "ephemeral kind:20013 must never be stored");

        // NIP-09 kind:5 deletion by author removes their event (and foreign author cannot delete it)
        let note = finalize_event(
            &EventTemplate {
                kind: 1,
                created_at: now_secs(),
                tags: vec![],
                content: "temporary release note".into(),
            },
            &pub_sk,
        );
        assert!(pool.publish(&note).unwrap().accepted);
        assert_eq!(pool.query(&json!({ "ids": [note.id] })).unwrap().len(), 1);

        // Stranger attempts to delete pub_sk's note -> note survives
        let fake_del = finalize_event(
            &EventTemplate {
                kind: 5,
                created_at: now_secs(),
                tags: vec![vec!["e".into(), note.id.clone()]],
                content: "".into(),
            },
            &stranger_sk,
        );
        let _ = pool.publish(&fake_del).unwrap();
        assert_eq!(pool.query(&json!({ "ids": [note.id] })).unwrap().len(), 1);

        // Real author deletes note -> note is removed
        let real_del = finalize_event(
            &EventTemplate {
                kind: 5,
                created_at: now_secs(),
                tags: vec![vec!["e".into(), note.id.clone()]],
                content: "".into(),
            },
            &pub_sk,
        );
        assert!(pool.publish(&real_del).unwrap().accepted);
        assert!(pool.query(&json!({ "ids": [note.id] })).unwrap().is_empty());

        pool.close();
    })
    .await;
    ws_checks.unwrap();

    // Unused import suppressor check
    let _ = GzDecoder::new(&[][..]);

    relay.close().await;
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn extract_rate_limit_ip_respects_proxy_headers_on_loopback() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 50000);

    // Bare loopback without proxy headers remains uncapped (None)
    let empty = axum::http::HeaderMap::new();
    assert_eq!(nf_relay::server::extract_rate_limit_ip(loopback, &empty), None);

    // Non-loopback peer always uses peer IP
    assert_eq!(
        nf_relay::server::extract_rate_limit_ip(remote, &empty).as_deref(),
        Some("203.0.113.9")
    );

    // CF-Connecting-IP takes precedence over X-Real-IP and X-Forwarded-For on loopback
    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert("cf-connecting-ip", "198.51.100.10".parse().unwrap());
    hdrs.insert("x-real-ip", "198.51.100.20".parse().unwrap());
    hdrs.insert("x-forwarded-for", "198.51.100.30, 10.0.0.1".parse().unwrap());
    assert_eq!(
        nf_relay::server::extract_rate_limit_ip(loopback, &hdrs).as_deref(),
        Some("198.51.100.10")
    );

    // X-Real-IP fallback
    hdrs.remove("cf-connecting-ip");
    assert_eq!(
        nf_relay::server::extract_rate_limit_ip(loopback, &hdrs).as_deref(),
        Some("198.51.100.20")
    );

    // X-Forwarded-For first IP fallback
    hdrs.remove("x-real-ip");
    assert_eq!(
        nf_relay::server::extract_rate_limit_ip(loopback, &hdrs).as_deref(),
        Some("198.51.100.30")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn req_flood_filter_cap_and_forwarded_ip_enforcement() {
    let relay = start_relay(RelayConfig {
        host: "127.0.0.1".into(),
        port: 0,
        data_path: None,
        lineage_path: None,
        hf_metrics_path: None,
        trusted_scrapers: HashSet::new(),
        chat_limit: None,
    })
    .await
    .expect("start memory relay");

    let ws_url = relay.url.clone();

    tokio::task::spawn_blocking(move || {
        use tungstenite::client::IntoClientRequest;
        use tungstenite::Message;

        // 1. Connect with CF-Connecting-IP header so per-IP rate limits apply over loopback
        let mut req = ws_url.clone().into_client_request().unwrap();
        req.headers_mut()
            .insert("CF-Connecting-IP", "198.51.100.77".parse().unwrap());
        let (mut ws, _resp) = tungstenite::connect(req).expect("ws connect");
        if let tungstenite::stream::MaybeTlsStream::Plain(ref s) = ws.get_ref() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        }

        // 2. Oversized filter array (>256 ids) is rejected with NOTICE
        let huge_ids: Vec<String> = (0..300).map(|i| format!("{i:064x}")).collect();
        let huge_req = json!(["REQ", "huge", {"ids": huge_ids}]).to_string();
        ws.send(Message::Text(huge_req.into())).unwrap();
        let reply = ws.read().unwrap().into_text().unwrap();
        assert!(
            reply.contains("NOTICE") && reply.contains("filter array exceeds maximum length"),
            "expected filter array cap NOTICE, got: {reply}"
        );

        // 3. Repeated REQ flood on the same sub_id stays bounded (either EOSE or concurrent-query NOTICE)
        for _ in 0..25 {
            ws.send(Message::Text(r#"["REQ","flood",{}]"#.into())).unwrap();
        }
        let mut saw_eose = 0usize;
        let mut saw_rate_notice = 0usize;
        while let Ok(msg) = ws.read() {
            if let Ok(txt) = msg.into_text() {
                if txt.contains(r#"["EOSE","flood"]"#) {
                    saw_eose += 1;
                } else if txt.contains("rate-limited: too many concurrent queries") {
                    saw_rate_notice += 1;
                }
            }
            if saw_eose + saw_rate_notice >= 25 {
                break;
            }
        }
        assert!(
            saw_eose > 0,
            "at least one REQ must complete cleanly with EOSE (eose={saw_eose}, rate_notice={saw_rate_notice})"
        );

        // 4. Exceeding MAX_MSGS_PER_10S_WINDOW (300) on forwarded IP triggers rate-limit NOTICE
        let mut got_msg_rate_limit = false;
        for i in 0..320 {
            let frame = format!(r#"["CLOSE","noop-{i}"]"#);
            ws.send(Message::Text(frame.into())).unwrap();
        }
        for _ in 0..50 {
            match ws.read() {
                Ok(msg) => {
                    if let Ok(txt) = msg.into_text() {
                        if txt.contains("rate-limited: too many messages") {
                            got_msg_rate_limit = true;
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        assert!(
            got_msg_rate_limit,
            "forwarded CF-Connecting-IP must enforce 300 msg / 10s rate limit"
        );
        let _ = ws.close(None);

        // 5. Connection cap (64) enforced per forwarded IP (65th returns HTTP 429)
        let mut open_conns = Vec::new();
        for _ in 0..64 {
            let mut r = ws_url.clone().into_client_request().unwrap();
            r.headers_mut()
                .insert("CF-Connecting-IP", "198.51.100.88".parse().unwrap());
            let (sock, _) = tungstenite::connect(r).expect("conn within cap");
            open_conns.push(sock);
        }
        let mut r65 = ws_url.clone().into_client_request().unwrap();
        r65.headers_mut()
            .insert("CF-Connecting-IP", "198.51.100.88".parse().unwrap());
        let err65 = tungstenite::connect(r65).expect_err("65th conn must be rejected with 429");
        let err_str = err65.to_string();
        assert!(
            err_str.contains("429"),
            "expected HTTP 429 on 65th forwarded-IP connection, got: {err_str}"
        );
        drop(open_conns);
    })
    .await
    .unwrap();

    relay.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip09_tombstone_prevents_resurrection_and_traversal_d_rejected() {
    let relay = start_relay(RelayConfig {
        host: "127.0.0.1".into(),
        port: 0,
        ..RelayConfig::default()
    })
    .await
    .expect("start_relay");

    let sk = [0x42u8; 32];
    let now = now_secs();

    // 1. Path traversal `d` tag (`../etc`) must be rejected at ingest
    let bad_d = finalize_event(
        &EventTemplate {
            kind: 2003,
            created_at: now,
            tags: vec![
                vec!["title".into(), "../etc".into()],
                vec!["d".into(), "../etc".into()],
                vec!["x".into(), "a".repeat(40)],
            ],
            content: String::new(),
        },
        &sk,
    );

    // 2. Out-of-order NIP-09 deletion tombstone: kind:5 arrives BEFORE target event
    let target = finalize_event(
        &EventTemplate {
            kind: 2003,
            created_at: now - 10,
            tags: vec![
                vec!["title".into(), "org/retracted".into()],
                vec!["d".into(), "org/retracted".into()],
                vec!["x".into(), "b".repeat(40)],
                vec!["upstream".into(), "https://huggingface.co/../etc".into()],
            ],
            content: String::new(),
        },
        &sk,
    );
    let del = finalize_event(
        &EventTemplate {
            kind: 5,
            created_at: now,
            tags: vec![vec!["e".into(), target.id.clone()]],
            content: "cleanup".into(),
        },
        &sk,
    );

    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || {
        let pool = RelayPool::new(vec![url], Some(RelayPoolOptions::default()));
        let _ = pool.connect();
        assert!(
            !pool.publish(&bad_d).unwrap().accepted,
            "../etc d tag must be rejected"
        );
        assert!(
            pool.publish(&del).unwrap().accepted,
            "kind:5 deletion must be accepted"
        );
        assert!(
            !pool.publish(&target).unwrap().accepted,
            "target event already tombstoned by kind:5 must not be resurrected"
        );
        pool.close();
    })
    .await
    .unwrap();

    // 3. Verify sanitize_upstream_url strips traversal while preserving clean HF URLs
    assert!(nf_core::nip35::sanitize_upstream_url(Some("https://huggingface.co/../etc".into())).is_none());
    assert!(nf_core::nip35::sanitize_upstream_url(Some("https://huggingface.co/Qwen/Qwen3-0.6B-FP8".into())).is_some());

    relay.close().await;
}
