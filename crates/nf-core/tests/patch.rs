//! Unit & protocol parity tests for `nf_core::patch` (kind: 2006 weight patches).

use nf_core::event::{finalize_event, EventTemplate};
use nf_core::patch::{
    base64_to_bytes, build_weight_patch_event_template, bytes_to_base64, create_weight_patch_event,
    decode_and_verify_weight_patch, dequantize_q4_nibble_vector, inspect_weight_patch_bytes,
    is_zlib_header, parse_safetensors_header, parse_weight_patch_event,
    parse_weight_patch_event_with_opts, zlib_compress, zlib_decompress, WeightPatchFormat,
    WeightPatchInput, MAX_PATCH_RAW_BYTES, MAX_PATCH_ZLIB_BYTES, MAX_QR_BINARY_BYTES,
    PATCH_ENCODING, WEIGHT_PATCH_EVENT_KIND,
};
use serde_json::json;

fn sk() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = 7;
    s
}

fn build_safetensors(header: serde_json::Value, data: &[u8]) -> Vec<u8> {
    let hdr_bytes = serde_json::to_vec(&header).unwrap();
    let mut out = Vec::with_capacity(8 + hdr_bytes.len() + data.len());
    out.extend_from_slice(&(hdr_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(data);
    out
}

fn build_mock_rank1_patch() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0.5f32.to_le_bytes());
    data.extend_from_slice(&1.0f32.to_le_bytes());
    data.extend_from_slice(&2.0f32.to_le_bytes());
    // u_q4: 2 bytes -> 4 elements: [9 (+1), 7 (-1), 10 (+2), 6 (-2)]
    data.push((7 << 4) | 9);
    data.push((6 << 4) | 10);
    // v_q4: 1 byte -> 2 elements: [9 (+1), 10 (+2)]
    data.push((10 << 4) | 9);

    build_safetensors(
        json!({
            "__metadata__": { "author": "ripley", "format": "rank1-q4" },
            "layers.0.proj::scales": { "dtype": "F32", "shape": [3], "data_offsets": [0, 12] },
            "layers.0.proj::u_q4": { "dtype": "U8", "shape": [2], "data_offsets": [12, 14] },
            "layers.0.proj::v_q4": { "dtype": "U8", "shape": [1], "data_offsets": [14, 15] }
        }),
        &data,
    )
}

#[test]
fn protocol_constants_match_spec() {
    assert_eq!(WEIGHT_PATCH_EVENT_KIND, 2006);
    assert_eq!(MAX_PATCH_ZLIB_BYTES, 64 * 1024);
    assert_eq!(MAX_PATCH_RAW_BYTES, 512 * 1024);
    assert_eq!(MAX_QR_BINARY_BYTES, 2953);
    assert_eq!(PATCH_ENCODING, "safetensors+zlib+base64");
}

#[test]
fn base64_and_zlib_helpers_and_zip_bomb_guard() {
    let sample = b"nostrface kind-2006 weight patch payload";
    let b64 = bytes_to_base64(sample);
    assert_eq!(base64_to_bytes(&b64).unwrap(), sample);
    // Whitespace tolerated
    let spaced = format!("  {}\n\t{}  ", &b64[..8], &b64[8..]);
    assert_eq!(base64_to_bytes(&spaced).unwrap(), sample);
    // Invalid base64 rejected
    assert!(base64_to_bytes("").is_err());
    assert!(base64_to_bytes("A").is_err());
    assert!(base64_to_bytes("!!!!").is_err());
    assert!(base64_to_bytes("AA===").is_err());

    // Zlib round-trip & header validation
    let z = zlib_compress(sample).unwrap();
    assert!(is_zlib_header(&z));
    assert!(!is_zlib_header(b""));
    assert!(!is_zlib_header(b"x"));
    assert!(!is_zlib_header(&[0x1f, 0x8b, 0x08])); // gzip, not RFC 1950 zlib
    assert_eq!(zlib_decompress(&z, MAX_PATCH_RAW_BYTES).unwrap(), sample);
    assert!(zlib_decompress(&[0x1f, 0x8b, 0x08], MAX_PATCH_RAW_BYTES).is_err());

    // Zip-bomb guard: 600 KiB of zeros compresses to < 1 KiB of valid zlib
    let bomb_raw = vec![0u8; MAX_PATCH_RAW_BYTES + 64 * 1024];
    let bomb_zlib = zlib_compress(&bomb_raw).unwrap();
    assert!(bomb_zlib.len() < 2048, "bomb should compress tiny");
    let err = zlib_decompress(&bomb_zlib, MAX_PATCH_RAW_BYTES).unwrap_err();
    assert!(err.contains("exceeds max size"), "unexpected err: {err}");
}

#[test]
fn safetensors_header_classifies_all_four_formats() {
    // 1. rank1-q4
    let r1_bytes = build_mock_rank1_patch();
    let r1 = parse_safetensors_header(&r1_bytes).unwrap();
    assert_eq!(r1.format, WeightPatchFormat::Rank1Q4);
    assert_eq!(r1.metadata.get("author").map(String::as_str), Some("ripley"));
    assert_eq!(r1.layers, vec!["layers.0.proj"]);
    assert_eq!(r1.rank1_layers.len(), 1);
    assert_eq!(r1.rank1_layers[0].layer, "layers.0.proj");
    assert_eq!(r1.rank1_layers[0].out_dim, 4);
    assert_eq!(r1.rank1_layers[0].in_dim, 2);
    assert_eq!(r1.rank1_layers[0].scales, Some([0.5, 1.0, 2.0]));

    // 2. lora
    let lora_bytes = build_safetensors(
        json!({
            "model.layers.0.q_proj.lora_A.weight": { "dtype": "F16", "shape": [4, 8], "data_offsets": [0, 64] },
            "model.layers.0.q_proj.lora_B.weight": { "dtype": "F16", "shape": [8, 4], "data_offsets": [64, 128] }
        }),
        &vec![0u8; 128],
    );
    let lora = parse_safetensors_header(&lora_bytes).unwrap();
    assert_eq!(lora.format, WeightPatchFormat::Lora);
    assert_eq!(lora.layers, vec!["model.layers.0.q_proj"]);
    assert!(lora.rank1_layers.is_empty());

    // 3. steering (all 1D tensors)
    let steer_bytes = build_safetensors(
        json!({
            "layers.12.resid_post.bias": { "dtype": "F32", "shape": [4], "data_offsets": [0, 16] }
        }),
        &vec![0u8; 16],
    );
    let steer = parse_safetensors_header(&steer_bytes).unwrap();
    assert_eq!(steer.format, WeightPatchFormat::Steering);
    assert_eq!(steer.layers, vec!["layers.12.resid_post"]);

    // 4. generic safetensors (2D non-lora)
    let gen_bytes = build_safetensors(
        json!({
            "model.layers.0.proj.weight": { "dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16] }
        }),
        &vec![0u8; 16],
    );
    let gen = parse_safetensors_header(&gen_bytes).unwrap();
    assert_eq!(gen.format, WeightPatchFormat::Safetensors);
    assert_eq!(gen.layers, vec!["model.layers.0.proj"]);
}

#[test]
fn safetensors_header_rejects_malformed_inputs() {
    // Too short
    assert!(parse_safetensors_header(b"12345").is_err());
    // Zero header length
    assert!(parse_safetensors_header(&[0u8; 16]).is_err());
    // High u32 non-zero
    let mut hi_bad = vec![0u8; 32];
    hi_bad[0] = 2;
    hi_bad[4] = 1;
    assert!(parse_safetensors_header(&hi_bad).is_err());
    // Header length beyond buffer
    let mut oob_hdr = vec![0u8; 16];
    oob_hdr[0..4].copy_from_slice(&100u32.to_le_bytes());
    assert!(parse_safetensors_header(&oob_hdr).is_err());
    // JSON array instead of object
    assert!(parse_safetensors_header(&build_safetensors(json!([1, 2, 3]), &[])).is_err());
    // Empty tensors (only __metadata__)
    assert!(
        parse_safetensors_header(&build_safetensors(json!({"__metadata__": {"a": "b"}}), &[]))
            .is_err()
    );
    // Out-of-bounds data_offsets
    assert!(parse_safetensors_header(&build_safetensors(
        json!({"t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 99]}}),
        &[0u8; 4]
    ))
    .is_err());
    // Reversed data_offsets
    assert!(parse_safetensors_header(&build_safetensors(
        json!({"t": {"dtype": "F32", "shape": [1], "data_offsets": [4, 2]}}),
        &[0u8; 4]
    ))
    .is_err());
}

#[test]
fn dequantize_q4_nibble_vector_math() {
    // byte 0: lo=9 (+1), hi=7 (-1); byte 1: lo=15 (+7), hi=0 (-8)
    let packed = [((7u8) << 4) | 9, ((0u8) << 4) | 15];
    let vec = dequantize_q4_nibble_vector(&packed, 0.5);
    assert_eq!(vec, vec![0.5, -0.5, 3.5, -4.0]);
}

#[test]
fn kind_2006_sign_parse_verify_roundtrip_and_tags() {
    let raw = build_mock_rank1_patch();
    let infohash = "a".repeat(40);
    let base_eid = "b".repeat(64);
    let long_summary = "x".repeat(600);

    let input = WeightPatchInput {
        title: "  Kimi K3 Abliteration Patch  ".into(),
        base_model_id: "moonshotai/Kimi-K3".into(),
        base_info_hash_hex: Some(infohash.to_uppercase()),
        base_event_id: Some(base_eid.to_uppercase()),
        summary: Some(long_summary),
        tags: vec!["Abliterated".into(), "  coding  ".into(), "weight-patch".into()],
        safetensors_bytes: Some(raw.clone()),
        zlib_bytes: None,
        created_at: Some(1_735_689_600),
    };

    let built = build_weight_patch_event_template(&input).unwrap();
    assert_eq!(built.template.kind, 2006);
    assert!(built.qr_ready);
    assert_eq!(built.raw_size, raw.len());

    // Verify exact tags
    let find_tag = |k: &str| -> Option<String> {
        built
            .template
            .tags
            .iter()
            .find(|t| t[0] == k)
            .map(|t| t[1].clone())
    };
    assert_eq!(find_tag("title").as_deref(), Some("Kimi K3 Abliteration Patch"));
    assert_eq!(find_tag("base").as_deref(), Some("moonshotai/Kimi-K3"));
    assert_eq!(find_tag("format").as_deref(), Some("rank1-q4"));
    assert_eq!(find_tag("encoding").as_deref(), Some(PATCH_ENCODING));
    assert_eq!(find_tag("x").as_deref(), Some(infohash.as_str()));
    assert_eq!(find_tag("e").as_deref(), Some(base_eid.as_str()));
    assert_eq!(find_tag("summary").unwrap().len(), 500);

    let t_tags: Vec<&str> = built
        .template
        .tags
        .iter()
        .filter(|t| t[0] == "t")
        .map(|t| t[1].as_str())
        .collect();
    assert_eq!(
        t_tags,
        vec!["weight-patch", "rank1-q4", "qr-ready", "abliterated", "coding"]
    );

    // Sign, parse, and verify
    let event = create_weight_patch_event(&input, &sk()).unwrap();
    let parsed = parse_weight_patch_event(&event).expect("valid kind-2006 event");
    assert_eq!(parsed.title, "Kimi K3 Abliteration Patch");
    assert_eq!(parsed.base_model_id, "moonshotai/Kimi-K3");
    assert_eq!(parsed.base_info_hash_hex.as_deref(), Some(infohash.as_str()));
    assert_eq!(parsed.base_event_id.as_deref(), Some(base_eid.as_str()));
    assert_eq!(parsed.format, WeightPatchFormat::Rank1Q4);
    assert!(parsed.qr_ready);
    assert_eq!(parsed.layers, vec!["layers.0.proj"]);

    let verified = decode_and_verify_weight_patch(&parsed).unwrap();
    assert_eq!(verified.safetensors_bytes, raw);
    assert_eq!(verified.header.format, WeightPatchFormat::Rank1Q4);

    // Round-trip from pre-compressed zlib yields identical raw SHA-256
    let insp_zlib = inspect_weight_patch_bytes(&verified.zlib_bytes).unwrap();
    assert_eq!(insp_zlib.sha256, built.sha256);
    assert_eq!(insp_zlib.zlib_sha256, built.zlib_sha256);
}

#[test]
fn layer_tags_capped_at_32_and_non_qr_omits_qr_ready() {
    // 40 layers -> capped at 32 layer tags in event; also generate > 2953 B compressed payload
    // using pseudo-random incompressible bytes so zlib_size > MAX_QR_BINARY_BYTES.
    let mut header_map = serde_json::Map::new();
    let mut data = Vec::new();
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for i in 0..40usize {
        let start = data.len();
        for _ in 0..100 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((state >> 56) as u8);
        }
        let end = data.len();
        header_map.insert(
            format!("layers.{i}.vec.bias"),
            json!({ "dtype": "U8", "shape": [100], "data_offsets": [start, end] }),
        );
    }
    let raw = build_safetensors(serde_json::Value::Object(header_map), &data);
    let built = build_weight_patch_event_template(&WeightPatchInput {
        title: "Large Steering Pack".into(),
        base_model_id: "org/model".into(),
        safetensors_bytes: Some(raw),
        ..Default::default()
    })
    .unwrap();

    assert!(!built.qr_ready, "incompressible 4 KiB payload should not be qrReady");
    let layer_count = built.template.tags.iter().filter(|t| t[0] == "layer").count();
    assert_eq!(layer_count, 32);
    let has_qr_tag = built
        .template
        .tags
        .iter()
        .any(|t| t[0] == "t" && t[1] == "qr-ready");
    assert!(!has_qr_tag);
}

#[test]
fn tampered_signature_and_hash_mismatches_are_rejected() {
    let raw = build_mock_rank1_patch();
    let event = create_weight_patch_event(
        &WeightPatchInput {
            title: "Legit Patch".into(),
            base_model_id: "org/model".into(),
            safetensors_bytes: Some(raw.clone()),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();

    // 1. Tampered signature -> rejected by parse_weight_patch_event
    let mut bad_sig = event.clone();
    bad_sig.sig = "00".repeat(64);
    assert!(parse_weight_patch_event(&bad_sig).is_none());
    // Skip-sig mode still parses structure
    assert!(parse_weight_patch_event_with_opts(&bad_sig, true).is_some());

    // 2. Re-signed event with tampered sha256 tag -> fails decode_and_verify_weight_patch
    let mut tampered_tags = event.tags.clone();
    for tag in &mut tampered_tags {
        if tag[0] == "sha256" {
            tag[1] = "f".repeat(64);
        }
    }
    let bad_sha_ev = finalize_event(
        &EventTemplate {
            kind: WEIGHT_PATCH_EVENT_KIND,
            created_at: event.created_at,
            tags: tampered_tags,
            content: event.content.clone(),
        },
        &sk(),
    );
    let parsed_bad_sha = parse_weight_patch_event(&bad_sha_ev).expect("structurally valid");
    let err = decode_and_verify_weight_patch(&parsed_bad_sha).unwrap_err();
    assert!(err.contains("Safetensors SHA-256 mismatch"), "got: {err}");

    // 3. Re-signed event with tampered zsha256 tag -> fails decode_and_verify_weight_patch
    let mut tampered_ztags = event.tags.clone();
    for tag in &mut tampered_ztags {
        if tag[0] == "zsha256" {
            tag[1] = "e".repeat(64);
        }
    }
    let bad_zsha_ev = finalize_event(
        &EventTemplate {
            kind: WEIGHT_PATCH_EVENT_KIND,
            created_at: event.created_at,
            tags: tampered_ztags,
            content: event.content.clone(),
        },
        &sk(),
    );
    let parsed_bad_zsha = parse_weight_patch_event(&bad_zsha_ev).expect("structurally valid");
    let err = decode_and_verify_weight_patch(&parsed_bad_zsha).unwrap_err();
    assert!(err.contains("Compressed patch SHA-256 mismatch"), "got: {err}");

    // 4. Wrong kind rejected
    let wrong_kind = finalize_event(
        &EventTemplate {
            kind: 2003,
            created_at: event.created_at,
            tags: event.tags.clone(),
            content: event.content.clone(),
        },
        &sk(),
    );
    assert!(parse_weight_patch_event(&wrong_kind).is_none());
}
