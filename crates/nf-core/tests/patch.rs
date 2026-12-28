//! Unit & protocol parity tests for `nf_core::patch` (kind: 2006 weight patches).

use nf_core::event::{finalize_event, EventTemplate};
use nf_core::patch::{
    base64_to_bytes, build_weight_patch_event_template, bytes_to_base64, create_weight_patch_event,
    decode_and_verify_weight_patch, dequantize_q4_nibble_vector, inspect_weight_patch_bytes,
    is_gguf_header, is_zlib_header, parse_glp_gguf_header, parse_safetensors_header,
    parse_weight_patch_event, parse_weight_patch_event_with_opts, zlib_compress, zlib_decompress,
    WeightPatchFormat, WeightPatchInput, GLP_GGUF_ENCODING, MAX_GLP_PATCH_RAW_BYTES,
    MAX_GLP_PATCH_ZLIB_BYTES, MAX_PATCH_RAW_BYTES, MAX_PATCH_ZLIB_BYTES, MAX_QR_BINARY_BYTES,
    PATCH_ENCODING, WEIGHT_PATCH_EVENT_KIND,
};
use serde_json::json;
use sha2::{Digest, Sha256};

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

// ---------------------------------------------------------------------------
// Weightless GLP GGUF v3 synthetic builder & comprehensive unit tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum TestGgufKv {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    Str(String),
    ArrU32(Vec<u32>),
    U64(u64),
    I64(i64),
    F64(f64),
}

fn push_gguf_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_gguf_kv(buf: &mut Vec<u8>, key: &str, val: &TestGgufKv) {
    push_gguf_str(buf, key);
    match val {
        TestGgufKv::U8(v) => {
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.push(*v);
        }
        TestGgufKv::I8(v) => {
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.push(*v as u8);
        }
        TestGgufKv::U16(v) => {
            buf.extend_from_slice(&2u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::I16(v) => {
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::U32(v) => {
            buf.extend_from_slice(&4u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::I32(v) => {
            buf.extend_from_slice(&5u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::F32(v) => {
            buf.extend_from_slice(&6u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::Bool(v) => {
            buf.extend_from_slice(&7u32.to_le_bytes());
            buf.push(if *v { 1 } else { 0 });
        }
        TestGgufKv::Str(s) => {
            buf.extend_from_slice(&8u32.to_le_bytes());
            push_gguf_str(buf, s);
        }
        TestGgufKv::ArrU32(items) => {
            buf.extend_from_slice(&9u32.to_le_bytes());
            buf.extend_from_slice(&4u32.to_le_bytes()); // elem_type = U32
            buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for item in items {
                buf.extend_from_slice(&item.to_le_bytes());
            }
        }
        TestGgufKv::U64(v) => {
            buf.extend_from_slice(&10u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::I64(v) => {
            buf.extend_from_slice(&11u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TestGgufKv::F64(v) => {
            buf.extend_from_slice(&12u32.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
    }
}

struct TestGgufTensor {
    name: String,
    layer_idx: u32,
    dims: Vec<u64>,
    ggml_type: u32,
    values: Vec<f32>,
    override_offset: Option<u64>,
}

fn make_unit_vec(hidden: usize, seed: u64) -> Vec<f32> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut raw = Vec::with_capacity(hidden);
    let mut sum_sq: f64 = 0.0;
    for _ in 0..hidden {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let x = (((state >> 40) as f64) / ((1u64 << 24) as f64)) * 2.0 - 1.0;
        raw.push(x);
        sum_sq += x * x;
    }
    let norm = sum_sq.sqrt().max(1e-12);
    raw.into_iter().map(|x| (x / norm) as f32).collect()
}

fn build_synthetic_glp_gguf(
    version: u32,
    alignment: usize,
    mut kvs: Vec<(String, TestGgufKv)>,
    tensors: Vec<TestGgufTensor>,
    auto_content_sha256: bool,
) -> Vec<u8> {
    if auto_content_sha256 {
        let mut order: Vec<usize> = (0..tensors.len()).collect();
        order.sort_by_key(|&i| tensors[i].layer_idx);
        let mut h = Sha256::new();
        for idx in order {
            for &v in &tensors[idx].values {
                h.update(v.to_le_bytes());
            }
        }
        let digest = hex::encode(h.finalize());
        kvs.push(("glp.content_sha256".into(), TestGgufKv::Str(digest)));
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"GGUF");
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    out.extend_from_slice(&(kvs.len() as u64).to_le_bytes());
    for (k, v) in &kvs {
        push_gguf_kv(&mut out, k, v);
    }

    let mut data = Vec::new();
    for t in &tensors {
        let off = t.override_offset.unwrap_or(data.len() as u64);
        push_gguf_str(&mut out, &t.name);
        out.extend_from_slice(&(t.dims.len() as u32).to_le_bytes());
        for &d in &t.dims {
            out.extend_from_slice(&d.to_le_bytes());
        }
        out.extend_from_slice(&t.ggml_type.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        for &v in &t.values {
            data.extend_from_slice(&v.to_le_bytes());
        }
    }

    let rem = out.len() % alignment;
    if rem != 0 {
        out.resize(out.len() + (alignment - rem), 0u8);
    }
    out.extend_from_slice(&data);
    out
}

#[test]
fn glp_constants_and_all_kv_types_and_layer_naming_conventions() {
    assert_eq!(GLP_GGUF_ENCODING, "gguf+zlib+base64");
    assert_eq!(MAX_GLP_PATCH_ZLIB_BYTES, 1408 * 1024);
    assert_eq!(MAX_GLP_PATCH_RAW_BYTES, 2 * 1024 * 1024);
    assert_eq!(WeightPatchFormat::GlpGguf.as_str(), "glp-gguf");
    assert_eq!(
        WeightPatchFormat::from_str_lossy("glp-gguf"),
        WeightPatchFormat::GlpGguf
    );

    // Exercise all 13 GGUF KV value types (0..=12), all 5 tensor naming patterns,
    // shapes [H], [H, 1], [1, H], out-of-order layers [10, 1, 9, 2, 3, 7] -> "L1-3,L7,L9-10".
    let kvs = vec![
        ("general.alignment".into(), TestGgufKv::U32(64)),
        ("glp.spec_version".into(), TestGgufKv::U32(3)),
        ("glp.mode".into(), TestGgufKv::Str("project".into())),
        ("glp.hook_point".into(), TestGgufKv::Str("hc_fold_pre_engram".into())),
        ("glp.alpha_default".into(), TestGgufKv::F32(1.25)),
        ("glp.rank".into(), TestGgufKv::U32(1)),
        ("glp.hidden_size".into(), TestGgufKv::U64(16)),
        ("glp.base_model".into(), TestGgufKv::Str("deepseek-ai/DeepSeek-V4.1-Flash".into())),
        ("glp.base_revision".into(), TestGgufKv::Str("deadbeef".into())),
        ("general.author".into(), TestGgufKv::Str("ripley".into())),
        ("general.license".into(), TestGgufKv::Str("apache-2.0".into())),
        ("general.name".into(), TestGgufKv::Str("mixed-range-glp".into())),
        ("general.description".into(), TestGgufKv::Str("Test GLP vector".into())),
        ("glp.layer_ids_zero_based".into(), TestGgufKv::ArrU32(vec![1, 2, 3, 7, 9, 10])),
        ("extra.u8".into(), TestGgufKv::U8(7)),
        ("extra.i8".into(), TestGgufKv::I8(-3)),
        ("extra.u16".into(), TestGgufKv::U16(512)),
        ("extra.i16".into(), TestGgufKv::I16(-512)),
        ("extra.i32".into(), TestGgufKv::I32(-42)),
        ("extra.bool".into(), TestGgufKv::Bool(true)),
        ("extra.i64".into(), TestGgufKv::I64(-999_999)),
        ("extra.f64".into(), TestGgufKv::F64(12.3456789)),
    ];
    let tensors = vec![
        TestGgufTensor {
            name: "direction.10".into(),
            layer_idx: 10,
            dims: vec![16],
            ggml_type: 0,
            values: make_unit_vec(16, 10),
            override_offset: None,
        },
        TestGgufTensor {
            name: "glp.layer.1.direction".into(),
            layer_idx: 1,
            dims: vec![16, 1],
            ggml_type: 0,
            values: make_unit_vec(16, 1),
            override_offset: None,
        },
        TestGgufTensor {
            name: "glp.layers.9.direction".into(),
            layer_idx: 9,
            dims: vec![1, 16],
            ggml_type: 0,
            values: make_unit_vec(16, 9),
            override_offset: None,
        },
        TestGgufTensor {
            name: "blk.2.glp.direction".into(),
            layer_idx: 2,
            dims: vec![16],
            ggml_type: 0,
            values: make_unit_vec(16, 2),
            override_offset: None,
        },
        TestGgufTensor {
            name: "layer.3.direction".into(),
            layer_idx: 3,
            dims: vec![16],
            ggml_type: 0,
            values: make_unit_vec(16, 3),
            override_offset: None,
        },
        TestGgufTensor {
            name: "direction.7".into(),
            layer_idx: 7,
            dims: vec![16],
            ggml_type: 0,
            values: make_unit_vec(16, 7),
            override_offset: None,
        },
    ];

    let gguf = build_synthetic_glp_gguf(3, 64, kvs, tensors, true);
    assert!(is_gguf_header(&gguf));

    let hdr = parse_glp_gguf_header(&gguf).expect("valid synthetic GLP GGUF");
    assert_eq!(hdr.format, WeightPatchFormat::GlpGguf);
    assert_eq!(hdr.container, "gguf");
    let glp = hdr.glp.as_ref().expect("glp metadata");
    assert_eq!(glp.spec_version, 3);
    assert_eq!(glp.mode, "project");
    assert_eq!(glp.hook_point.as_deref(), Some("hc_fold_pre_engram"));
    assert_eq!(glp.alpha_default, Some(1.25));
    assert_eq!(glp.rank, Some(1));
    assert_eq!(glp.hidden_size, 16);
    assert_eq!(glp.layer_indices, vec![1, 2, 3, 7, 9, 10]);
    assert_eq!(glp.layer_range, "L1-3,L7,L9-10");
    assert_eq!(
        glp.content_sha256.as_deref(),
        Some(glp.computed_content_sha256.as_str())
    );
}

#[test]
fn glp_gguf_roundtrip_publish_parse_verify_and_single_layer_range() {
    let kvs = vec![
        ("glp.spec_version".into(), TestGgufKv::U32(3)),
        ("glp.mode".into(), TestGgufKv::Str("project".into())),
        ("glp.hook_point".into(), TestGgufKv::Str("resid_post".into())),
        ("glp.alpha_default".into(), TestGgufKv::F32(0.75)),
        ("glp.layer_ids_zero_based".into(), TestGgufKv::Str("5".into())),
    ];
    let tensors = vec![TestGgufTensor {
        name: "direction.5".into(),
        layer_idx: 5,
        dims: vec![32],
        ggml_type: 0,
        values: make_unit_vec(32, 55),
        override_offset: None,
    }];
    let gguf = build_synthetic_glp_gguf(3, 32, kvs, tensors, true);

    // Inspect raw & compressed
    let insp_raw = inspect_weight_patch_bytes(&gguf).unwrap();
    assert_eq!(insp_raw.header.format, WeightPatchFormat::GlpGguf);
    assert_eq!(insp_raw.header.glp.as_ref().unwrap().layer_range, "L5");
    let insp_zlib = inspect_weight_patch_bytes(&insp_raw.zlib_bytes).unwrap();
    assert_eq!(insp_zlib.sha256, insp_raw.sha256);

    // Build & sign kind:2006 event
    let ev = create_weight_patch_event(
        &WeightPatchInput {
            title: "Single-layer GLP Steering".into(),
            base_model_id: "deepseek-ai/DeepSeek-V4.1-Flash".into(),
            safetensors_bytes: Some(gguf.clone()),
            created_at: Some(1_760_000_000),
            ..Default::default()
        },
        &sk(),
    )
    .unwrap();

    let parsed = parse_weight_patch_event(&ev).expect("valid GLP kind:2006 event");
    assert_eq!(parsed.format, WeightPatchFormat::GlpGguf);
    assert_eq!(parsed.encoding, GLP_GGUF_ENCODING);
    assert_eq!(parsed.glp_version, Some(3));
    assert_eq!(parsed.glp_hook.as_deref(), Some("resid_post"));
    assert_eq!(parsed.glp_alpha, Some(0.75));
    assert_eq!(parsed.glp_hidden, Some(32));
    assert_eq!(parsed.glp_layers.as_deref(), Some("L5"));
    assert_eq!(
        parsed.glp_content_sha256.as_deref(),
        Some(insp_raw.header.glp.as_ref().unwrap().computed_content_sha256.as_str())
    );
    assert!(parsed.tags.contains(&"weightless".to_string()));
    assert!(parsed.tags.contains(&"steering".to_string()));
    assert!(parsed.tags.contains(&"glp-gguf".to_string()));

    let verified = decode_and_verify_weight_patch(&parsed).unwrap();
    assert_eq!(verified.safetensors_bytes, gguf);
    assert_eq!(verified.header.format, WeightPatchFormat::GlpGguf);
    assert_eq!(verified.header.container, "gguf");
}

#[test]
fn glp_gguf_rejects_bad_norm_sha256_zip_bomb_and_invalid_headers() {
    let base_kvs = || {
        vec![
            ("glp.spec_version".into(), TestGgufKv::U32(3)),
            ("glp.mode".into(), TestGgufKv::Str("project".into())),
        ]
    };

    // 1. Non-unit L2 norm rejected
    let bad_norm = build_synthetic_glp_gguf(
        3,
        32,
        base_kvs(),
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: vec![1.0, 1.0, 0.0, 0.0], // norm = sqrt(2) != 1.0
            override_offset: None,
        }],
        false,
    );
    let err = parse_glp_gguf_header(&bad_norm).unwrap_err();
    assert!(err.contains("L2 norm"), "unexpected err: {err}");

    // 2. Non-finite F32 (NaN) rejected
    let nan_vec = build_synthetic_glp_gguf(
        3,
        32,
        base_kvs(),
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![2],
            ggml_type: 0,
            values: vec![f32::NAN, 1.0],
            override_offset: None,
        }],
        false,
    );
    let err = parse_glp_gguf_header(&nan_vec).unwrap_err();
    assert!(err.contains("Non-finite"), "unexpected err: {err}");

    // 3. Bad glp.content_sha256 rejected
    let mut bad_sha_kvs = base_kvs();
    bad_sha_kvs.push(("glp.content_sha256".into(), TestGgufKv::Str("0".repeat(64))));
    let bad_sha = build_synthetic_glp_gguf(
        3,
        32,
        bad_sha_kvs,
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![8],
            ggml_type: 0,
            values: make_unit_vec(8, 1),
            override_offset: None,
        }],
        false,
    );
    let err = parse_glp_gguf_header(&bad_sha).unwrap_err();
    assert!(err.contains("content_sha256 mismatch"), "unexpected err: {err}");

    // 4. Zip bomb > MAX_GLP_PATCH_RAW_BYTES (1.5 MiB) rejected by inspect_weight_patch_bytes
    let mut bomb = vec![0u8; MAX_GLP_PATCH_RAW_BYTES + 64 * 1024];
    bomb[0..4].copy_from_slice(b"GGUF");
    let bomb_z = zlib_compress(&bomb).unwrap();
    assert!(bomb_z.len() < 8192);
    let err = inspect_weight_patch_bytes(&bomb_z).unwrap_err();
    assert!(err.contains("exceeds max size"), "unexpected err: {err}");

    // 5. Safetensors zip bomb between 512 KiB and 1.5 MiB still rejected at 512 KiB cap
    let st_bomb = vec![0u8; MAX_PATCH_RAW_BYTES + 32 * 1024];
    let st_bomb_z = zlib_compress(&st_bomb).unwrap();
    let err = inspect_weight_patch_bytes(&st_bomb_z).unwrap_err();
    assert!(err.contains("exceeds max size"), "unexpected err: {err}");

    // 6. Wrong GGUF version (v2), conflicting spec_version/version, bad mode, bad alpha, bad rank
    let v2 = build_synthetic_glp_gguf(
        2,
        32,
        base_kvs(),
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: make_unit_vec(4, 1),
            override_offset: None,
        }],
        false,
    );
    assert!(parse_glp_gguf_header(&v2).unwrap_err().contains("version 2"));

    let conflict_ver = build_synthetic_glp_gguf(
        3,
        32,
        vec![
            ("glp.spec_version".into(), TestGgufKv::U32(3)),
            ("glp.version".into(), TestGgufKv::U32(2)),
        ],
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: make_unit_vec(4, 1),
            override_offset: None,
        }],
        false,
    );
    assert!(parse_glp_gguf_header(&conflict_ver).unwrap_err().contains("Conflicting"));

    let bad_mode = build_synthetic_glp_gguf(
        3,
        32,
        vec![
            ("glp.spec_version".into(), TestGgufKv::U32(3)),
            ("glp.mode".into(), TestGgufKv::Str("add".into())),
        ],
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: make_unit_vec(4, 1),
            override_offset: None,
        }],
        false,
    );
    assert!(parse_glp_gguf_header(&bad_mode).unwrap_err().contains("glp.mode"));

    let bad_alpha = build_synthetic_glp_gguf(
        3,
        32,
        vec![
            ("glp.spec_version".into(), TestGgufKv::U32(3)),
            ("glp.alpha_default".into(), TestGgufKv::F32(9.5)),
        ],
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: make_unit_vec(4, 1),
            override_offset: None,
        }],
        false,
    );
    assert!(parse_glp_gguf_header(&bad_alpha).unwrap_err().contains("alpha"));

    let bad_layer_ids = build_synthetic_glp_gguf(
        3,
        32,
        vec![
            ("glp.spec_version".into(), TestGgufKv::U32(3)),
            ("glp.layer_ids_zero_based".into(), TestGgufKv::Str("0,1".into())),
        ],
        vec![TestGgufTensor {
            name: "direction.0".into(),
            layer_idx: 0,
            dims: vec![4],
            ggml_type: 0,
            values: make_unit_vec(4, 1),
            override_offset: None,
        }],
        false,
    );
    assert!(parse_glp_gguf_header(&bad_layer_ids)
        .unwrap_err()
        .contains("glp.layer_ids_zero_based"));

    // Duplicate layer index rejected
    let dup_layer = build_synthetic_glp_gguf(
        3,
        32,
        base_kvs(),
        vec![
            TestGgufTensor {
                name: "direction.1".into(),
                layer_idx: 1,
                dims: vec![4],
                ggml_type: 0,
                values: make_unit_vec(4, 1),
                override_offset: None,
            },
            TestGgufTensor {
                name: "blk.1.glp.direction".into(),
                layer_idx: 1,
                dims: vec![4],
                ggml_type: 0,
                values: make_unit_vec(4, 2),
                override_offset: None,
            },
        ],
        false,
    );
    assert!(parse_glp_gguf_header(&dup_layer)
        .unwrap_err()
        .contains("Duplicate GLP layer index"));

    // Overlapping spans rejected
    let overlap = build_synthetic_glp_gguf(
        3,
        32,
        base_kvs(),
        vec![
            TestGgufTensor {
                name: "direction.1".into(),
                layer_idx: 1,
                dims: vec![4],
                ggml_type: 0,
                values: make_unit_vec(4, 1),
                override_offset: Some(0),
            },
            TestGgufTensor {
                name: "direction.2".into(),
                layer_idx: 2,
                dims: vec![4],
                ggml_type: 0,
                values: make_unit_vec(4, 2),
                override_offset: Some(8),
            },
        ],
        false,
    );
    assert!(parse_glp_gguf_header(&overlap)
        .unwrap_err()
        .contains("Overlapping"));
}

#[test]
fn real_weightless_glp_fixture_if_present() {
    let fixture = std::path::Path::new("/tmp/glp-real-fixture.gguf");
    if !fixture.exists() {
        return;
    }
    let raw = std::fs::read(fixture).expect("read real GLP fixture");
    assert_eq!(raw.len(), 617_664);

    let inspected = inspect_weight_patch_bytes(&raw).expect("inspect real GLP GGUF");
    assert_eq!(inspected.header.format, WeightPatchFormat::GlpGguf);
    assert_eq!(inspected.header.container, "gguf");
    let glp = inspected.header.glp.as_ref().expect("glp metadata");
    assert_eq!(glp.spec_version, 3);
    assert_eq!(glp.mode, "project");
    assert_eq!(glp.hook_point.as_deref(), Some("hc_fold_pre_engram"));
    assert_eq!(glp.alpha_default, Some(1.0));
    assert_eq!(glp.rank, Some(1));
    assert_eq!(glp.hidden_size, 5120);
    assert_eq!(glp.layer_indices, (1u32..=30).collect::<Vec<_>>());
    assert_eq!(glp.layer_range, "L1-30");
    assert_eq!(
        glp.computed_content_sha256,
        "59a8ced8ef231d81544de76559a407c48258a1aadd9efb60bb035c0c1836f4cf"
    );
    assert_eq!(
        glp.base_model.as_deref(),
        Some("deepseek-ai/DeepSeek-V4.1-Flash-1214")
    );
    assert!(inspected.zlib_bytes.len() <= MAX_GLP_PATCH_ZLIB_BYTES);

    let ev = create_weight_patch_event(
        &WeightPatchInput {
            title: glp.name.clone().unwrap(),
            base_model_id: glp.base_model.clone().unwrap(),
            summary: glp.description.clone(),
            safetensors_bytes: Some(raw.clone()),
            created_at: Some(1_765_800_000),
            ..Default::default()
        },
        &sk(),
    )
    .expect("sign real GLP event");

    let parsed = parse_weight_patch_event(&ev).expect("parse real GLP event");
    assert_eq!(parsed.format, WeightPatchFormat::GlpGguf);
    assert_eq!(parsed.encoding, GLP_GGUF_ENCODING);
    assert_eq!(parsed.glp_version, Some(3));
    assert_eq!(parsed.glp_hook.as_deref(), Some("hc_fold_pre_engram"));
    assert_eq!(parsed.glp_alpha, Some(1.0));
    assert_eq!(parsed.glp_hidden, Some(5120));
    assert_eq!(parsed.glp_layers.as_deref(), Some("L1-30"));
    assert_eq!(
        parsed.glp_content_sha256.as_deref(),
        Some("59a8ced8ef231d81544de76559a407c48258a1aadd9efb60bb035c0c1836f4cf")
    );

    let verified = decode_and_verify_weight_patch(&parsed).expect("verify real GLP event");
    assert_eq!(verified.safetensors_bytes, raw);
}
