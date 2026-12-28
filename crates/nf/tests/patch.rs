//! End-to-end offline CLI tests for `nf patch <inspect|list|publish|export|apply>`.
//! Matches `apps/cli/test/patch.test.ts` plus F32/BF16/F16 numerical verification,
//! sharded `model.safetensors.index.json` lookup, `.bak` backup, and tamper checks.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};

use nf::bech32::encode_nsec;
use nf::cli::dispatch;
use nf::patch::{bf16_to_f32, f16_to_f32, f32_to_bf16, f32_to_f16};
use nf::relay::{PublishJson, RelayTransport};
use nf_core::event::{finalize_event, Event, EventTemplate};
use nf_core::patch::{parse_safetensors_header, zlib_compress, zlib_decompress, MAX_PATCH_RAW_BYTES, WEIGHT_PATCH_EVENT_KIND};

struct MockRelay {
    events: Mutex<Vec<Event>>,
}

impl MockRelay {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn with_events(events: Vec<Event>) -> Self {
        Self {
            events: Mutex::new(events),
        }
    }
}

impl RelayTransport for MockRelay {
    fn query(
        &self,
        _relays: &[String],
        _timeout_ms: u64,
        _filter: &Value,
    ) -> Result<Vec<Event>, String> {
        Ok(self.events.lock().unwrap().clone())
    }

    fn publish(
        &self,
        _relays: &[String],
        _timeout_ms: u64,
        event: &Event,
    ) -> Result<PublishJson, String> {
        self.events.lock().unwrap().push(event.clone());
        Ok(PublishJson {
            accepted: true,
            accepted_by: vec!["ws://mock".into()],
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

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nf-patch-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_safetensors(header: Value, data: &[u8]) -> Vec<u8> {
    let hdr = serde_json::to_vec(&header).unwrap();
    let mut out = Vec::with_capacity(8 + hdr.len() + data.len());
    out.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    out
}

/// Exact same mock rank-1 Q4 patch as `apps/cli/test/patch.test.ts`:
/// u = [0.5, -0.5, 1.0, -1.0], v = [1.0, 2.0], alpha = 2.0
/// delta = alpha * (u @ v^T):
///   row 0 = [ 1.0,  2.0]
///   row 1 = [-1.0, -2.0]
///   row 2 = [ 2.0,  4.0]
///   row 3 = [-2.0, -4.0]
fn build_mock_patch_safetensors() -> Vec<u8> {
    let mut data = Vec::with_capacity(15);
    data.extend_from_slice(&0.5f32.to_le_bytes());
    data.extend_from_slice(&1.0f32.to_le_bytes());
    data.extend_from_slice(&2.0f32.to_le_bytes());
    data.push((7 << 4) | 9);
    data.push((6 << 4) | 10);
    data.push((10 << 4) | 9);
    build_safetensors(
        json!({
            "layers.0.proj::scales": { "dtype": "F32", "shape": [3], "data_offsets": [0, 12] },
            "layers.0.proj::u_q4": { "dtype": "U8", "shape": [2], "data_offsets": [12, 14] },
            "layers.0.proj::v_q4": { "dtype": "U8", "shape": [1], "data_offsets": [14, 15] }
        }),
        &data,
    )
}

fn build_model_f32(tensor_name: &str, init: f32) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 * 2 * 4);
    for _ in 0..8 {
        data.extend_from_slice(&init.to_le_bytes());
    }
    build_safetensors(
        json!({
            tensor_name: { "dtype": "F32", "shape": [4, 2], "data_offsets": [0, 32] }
        }),
        &data,
    )
}

fn build_model_bf16(tensor_name: &str, init: f32) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 * 2 * 2);
    let b = f32_to_bf16(init);
    for _ in 0..8 {
        data.extend_from_slice(&b.to_le_bytes());
    }
    build_safetensors(
        json!({
            tensor_name: { "dtype": "BF16", "shape": [4, 2], "data_offsets": [0, 16] }
        }),
        &data,
    )
}

fn build_model_f16(tensor_name: &str, init: f32) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 * 2 * 2);
    let h = f32_to_f16(init);
    for _ in 0..8 {
        data.extend_from_slice(&h.to_le_bytes());
    }
    build_safetensors(
        json!({
            tensor_name: { "dtype": "F16", "shape": [4, 2], "data_offsets": [0, 16] }
        }),
        &data,
    )
}

fn read_f32_matrix(buf: &[u8]) -> Vec<f32> {
    let hdr = parse_safetensors_header(buf).unwrap();
    let start = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[0];
    let end = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[1];
    buf[start..end]
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn read_bf16_matrix(buf: &[u8]) -> Vec<f32> {
    let hdr = parse_safetensors_header(buf).unwrap();
    let start = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[0];
    let end = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[1];
    buf[start..end]
        .chunks_exact(2)
        .map(|c| bf16_to_f32(u16::from_le_bytes([c[0], c[1]])))
        .collect()
}

fn read_f16_matrix(buf: &[u8]) -> Vec<f32> {
    let hdr = parse_safetensors_header(buf).unwrap();
    let start = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[0];
    let end = 8 + hdr.header_byte_length + hdr.tensors[0].data_offsets[1];
    buf[start..end]
        .chunks_exact(2)
        .map(|c| f16_to_f32(u16::from_le_bytes([c[0], c[1]])))
        .collect()
}

#[test]
fn full_lifecycle_publish_list_inspect_export_apply_f32() {
    let dir = temp_dir("lifecycle");
    let patch_file = dir.join("patch.safetensors");
    let patch_zlib_file = dir.join("patch.zlib");
    let model_file = dir.join("model.safetensors");
    let patched_file = dir.join("model.patched.safetensors");
    let exported_file = dir.join("exported.safetensors");
    let exported_zlib = dir.join("exported.zlib");

    let patch_bytes = build_mock_patch_safetensors();
    fs::write(&patch_file, &patch_bytes).unwrap();
    fs::write(&patch_zlib_file, zlib_compress(&patch_bytes).unwrap()).unwrap();
    fs::write(&model_file, build_model_f32("model.layers.0.proj.weight", 10.0)).unwrap();

    let relay = MockRelay::new();
    let mut secret = [0u8; 32];
    secret[31] = 42;
    let nsec = encode_nsec(&secret);

    // 0. Inspect local .safetensors and .zlib files
    let (code, out) = run(&["patch", "inspect", patch_file.to_str().unwrap()], &relay);
    assert_eq!(code, 0, "inspect file: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["source"], "file");
    assert_eq!(v["format"], "rank1-q4");
    assert_eq!(v["qrReady"], true);
    assert_eq!(v["qrMaxBytes"], 2953);

    let (code_z, out_z) = run(&["patch", "inspect", patch_zlib_file.to_str().unwrap()], &relay);
    assert_eq!(code_z, 0, "inspect zlib: {out_z}");
    let vz: Value = serde_json::from_str(&out_z).unwrap();
    assert_eq!(vz["sha256"], v["sha256"]);

    // 1. Dry-run publish (no nsec/relay required)
    let (code_dry, out_dry) = run(
        &[
            "patch",
            "publish",
            patch_file.to_str().unwrap(),
            "--base",
            "moonshotai/Kimi-K3",
            "--dry-run",
        ],
        &relay,
    );
    assert_eq!(code_dry, 0, "publish dry-run: {out_dry}");
    let vdry: Value = serde_json::from_str(&out_dry).unwrap();
    assert_eq!(vdry["dryRun"], true);
    assert_eq!(vdry["title"], "Kimi-K3 rank1-q4 patch");

    // 2. Publish to relay
    let (code_pub, out_pub) = run(
        &[
            "patch",
            "publish",
            patch_file.to_str().unwrap(),
            "--base",
            "moonshotai/Kimi-K3",
            "--title",
            "Test Rank-1 Patch",
            "--summary",
            "Unit test patch",
            "--tag",
            "abliterated",
            "--relay",
            "ws://mock",
            "--nsec",
            &nsec,
        ],
        &relay,
    );
    assert_eq!(code_pub, 0, "publish: {out_pub}");
    let pub_json: Value = serde_json::from_str(&out_pub).unwrap();
    assert_eq!(pub_json["ok"], true);
    assert_eq!(pub_json["qrReady"], true);
    assert_eq!(pub_json["format"], "rank1-q4");
    assert_eq!(pub_json["relaysAccepted"], 1);
    assert!(pub_json["npub"].as_str().unwrap().starts_with("npub1"));
    let event_id = pub_json["eventId"].as_str().unwrap().to_string();

    // 3. List with case-insensitive --base filter
    let (code_list, out_list) = run(
        &["patch", "list", "--base", "kimi-k3", "--relay", "ws://mock"],
        &relay,
    );
    assert_eq!(code_list, 0, "list: {out_list}");
    let list_json: Value = serde_json::from_str(&out_list).unwrap();
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["patches"][0]["id"], event_id);
    assert_eq!(list_json["patches"][0]["summary"], "Unit test patch");

    // Non-matching --base filter returns 0
    let (code_empty, out_empty) = run(
        &["patch", "list", "--base", "llama-99", "--relay", "ws://mock"],
        &relay,
    );
    assert_eq!(code_empty, 0);
    let empty_json: Value = serde_json::from_str(&out_empty).unwrap();
    assert_eq!(empty_json["count"], 0);

    // 4. Inspect from relay by event ID
    let (code_insp, out_insp) = run(
        &["patch", "inspect", &event_id, "--relay", "ws://mock"],
        &relay,
    );
    assert_eq!(code_insp, 0, "inspect nostr: {out_insp}");
    let insp_json: Value = serde_json::from_str(&out_insp).unwrap();
    assert_eq!(insp_json["ok"], true);
    assert_eq!(insp_json["source"], "nostr");
    assert_eq!(insp_json["rank1Layers"][0]["layer"], "layers.0.proj");
    assert_eq!(insp_json["rank1Layers"][0]["outDim"], 4);
    assert_eq!(insp_json["rank1Layers"][0]["inDim"], 2);

    // 5. Export raw safetensors & zlib
    let (code_exp, out_exp) = run(
        &[
            "patch",
            "export",
            &event_id,
            "--out",
            exported_file.to_str().unwrap(),
            "--relay",
            "ws://mock",
        ],
        &relay,
    );
    assert_eq!(code_exp, 0, "export raw: {out_exp}");
    assert_eq!(fs::read(&exported_file).unwrap(), patch_bytes);

    let (code_expz, out_expz) = run(
        &[
            "patch",
            "export",
            "--zlib",
            &event_id,
            "--out",
            exported_zlib.to_str().unwrap(),
            "--relay",
            "ws://mock",
        ],
        &relay,
    );
    assert_eq!(code_expz, 0, "export zlib: {out_expz}");
    let expz_json: Value = serde_json::from_str(&out_expz).unwrap();
    assert_eq!(expz_json["encoding"], "zlib");
    let raw_from_z = zlib_decompress(&fs::read(&exported_zlib).unwrap(), MAX_PATCH_RAW_BYTES).unwrap();
    assert_eq!(raw_from_z, patch_bytes);

    // 6. Apply directly from relay event ID to F32 model shard
    let (code_app, out_app) = run(
        &[
            "patch",
            "apply",
            &event_id,
            "--model",
            model_file.to_str().unwrap(),
            "--out",
            patched_file.to_str().unwrap(),
            "--relay",
            "ws://mock",
        ],
        &relay,
    );
    assert_eq!(code_app, 0, "apply f32: {out_app}");
    let app_json: Value = serde_json::from_str(&out_app).unwrap();
    assert_eq!(app_json["applied"].as_array().unwrap().len(), 1);
    assert_eq!(app_json["applied"][0]["dtype"], "F32");

    // Verify exact math:
    // row 0 = [11.0, 12.0], row 1 = [9.0, 8.0], row 2 = [12.0, 14.0], row 3 = [8.0, 6.0]
    let vals = read_f32_matrix(&fs::read(&patched_file).unwrap());
    let expected = [11.0f32, 12.0, 9.0, 8.0, 12.0, 14.0, 8.0, 6.0];
    for (got, exp) in vals.iter().zip(expected.iter()) {
        assert!((got - exp).abs() < 1e-5, "got {got}, expected {exp}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_bf16_and_f16_and_sharded_index_with_bak() {
    let dir = temp_dir("bf16-f16-sharded");
    let model_dir = dir.join("model");
    fs::create_dir_all(&model_dir).unwrap();

    // Two-layer rank-1 Q4 patch targeting shard-1 (BF16) and shard-2 (F16)
    let mut data = Vec::new();
    // Layer A: same math as mock patch (deltas: [1,2], [-1,-2], [2,4], [-2,-4])
    data.extend_from_slice(&0.5f32.to_le_bytes());
    data.extend_from_slice(&1.0f32.to_le_bytes());
    data.extend_from_slice(&2.0f32.to_le_bytes());
    data.push((7 << 4) | 9);
    data.push((6 << 4) | 10);
    data.push((10 << 4) | 9);
    // Layer B: identical values
    data.extend_from_slice(&0.5f32.to_le_bytes());
    data.extend_from_slice(&1.0f32.to_le_bytes());
    data.extend_from_slice(&2.0f32.to_le_bytes());
    data.push((7 << 4) | 9);
    data.push((6 << 4) | 10);
    data.push((10 << 4) | 9);

    let patch_bytes = build_safetensors(
        json!({
            "layers.0.proj::scales": { "dtype": "F32", "shape": [3], "data_offsets": [0, 12] },
            "layers.0.proj::u_q4":   { "dtype": "U8",  "shape": [2], "data_offsets": [12, 14] },
            "layers.0.proj::v_q4":   { "dtype": "U8",  "shape": [1], "data_offsets": [14, 15] },
            "layers.1.proj::scales": { "dtype": "F32", "shape": [3], "data_offsets": [15, 27] },
            "layers.1.proj::u_q4":   { "dtype": "U8",  "shape": [2], "data_offsets": [27, 29] },
            "layers.1.proj::v_q4":   { "dtype": "U8",  "shape": [1], "data_offsets": [29, 30] }
        }),
        &data,
    );
    let patch_file = dir.join("multi.safetensors");
    fs::write(&patch_file, &patch_bytes).unwrap();

    let shard1 = model_dir.join("model-00001-of-00002.safetensors");
    let shard2 = model_dir.join("model-00002-of-00002.safetensors");
    let shard1_orig = build_model_bf16("model.layers.0.proj.weight", 10.0);
    let shard2_orig = build_model_f16("layers.1.proj.weight", 10.0);
    fs::write(&shard1, &shard1_orig).unwrap();
    fs::write(&shard2, &shard2_orig).unwrap();
    fs::write(
        model_dir.join("model.safetensors.index.json"),
        serde_json::to_vec_pretty(&json!({
            "weight_map": {
                "model.layers.0.proj.weight": "model-00001-of-00002.safetensors",
                "layers.1.proj.weight": "model-00002-of-00002.safetensors"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let relay = MockRelay::new();

    // Dry-run does not modify shards or create .bak
    let (code_dry, out_dry) = run(
        &[
            "patch",
            "apply",
            patch_file.to_str().unwrap(),
            "--model",
            model_dir.to_str().unwrap(),
            "--dry-run",
        ],
        &relay,
    );
    assert_eq!(code_dry, 0, "apply dry-run: {out_dry}");
    let vdry: Value = serde_json::from_str(&out_dry).unwrap();
    assert_eq!(vdry["dryRun"], true);
    assert_eq!(vdry["applied"].as_array().unwrap().len(), 2);
    assert!(!model_dir.join("model-00001-of-00002.safetensors.bak").exists());

    // In-place apply across both shards
    let (code, out) = run(
        &[
            "patch",
            "apply",
            patch_file.to_str().unwrap(),
            "--model",
            model_dir.to_str().unwrap(),
        ],
        &relay,
    );
    assert_eq!(code, 0, "apply in-place: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], false);
    assert_eq!(v["applied"].as_array().unwrap().len(), 2);

    // Backups exist and match untouched originals byte-for-byte
    let bak1 = model_dir.join("model-00001-of-00002.safetensors.bak");
    let bak2 = model_dir.join("model-00002-of-00002.safetensors.bak");
    assert_eq!(fs::read(&bak1).unwrap(), shard1_orig);
    assert_eq!(fs::read(&bak2).unwrap(), shard2_orig);

    // Patched BF16 and F16 values match exact expected results
    let expected = [11.0f32, 12.0, 9.0, 8.0, 12.0, 14.0, 8.0, 6.0];
    let bf16_vals = read_bf16_matrix(&fs::read(&shard1).unwrap());
    let f16_vals = read_f16_matrix(&fs::read(&shard2).unwrap());
    assert_eq!(bf16_vals, expected);
    assert_eq!(f16_vals, expected);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bf16_and_f16_rounding_edge_cases() {
    // BF16 round-to-nearest-even: 1.0 + 0.5 ULP (even LSB -> stays 1.0),
    // 1.0 + 1.5 ULP (odd LSB -> rounds up to 1.0 + 2 ULP).
    let one_bf16 = f32_to_bf16(1.0);
    assert_eq!(bf16_to_f32(one_bf16), 1.0);
    // 0x3f80_8000 is exact tie between 0x3f80 (even) and 0x3f81 -> rounds to 0x3f80
    assert_eq!(f32_to_bf16(f32::from_bits(0x3f80_8000)), 0x3f80);
    // 0x3f81_8000 is exact tie between 0x3f81 (odd) and 0x3f82 -> rounds to 0x3f82
    assert_eq!(f32_to_bf16(f32::from_bits(0x3f81_8000)), 0x3f82);

    // IEEE 754 F16 special values & rounding
    assert_eq!(f32_to_f16(0.0), 0x0000);
    assert_eq!(f32_to_f16(-0.0), 0x8000);
    assert_eq!(f32_to_f16(1.0), 0x3c00);
    assert_eq!(f16_to_f32(0x3c00), 1.0);
    assert_eq!(f32_to_f16(65504.0), 0x7bff);
    assert_eq!(f32_to_f16(65520.0), 0x7c00); // ties to even -> +Inf
    assert_eq!(f32_to_f16(f32::INFINITY), 0x7c00);
    assert_eq!(f32_to_f16(f32::NEG_INFINITY), 0xfc00);
    assert!(f16_to_f32(f32_to_f16(f32::NAN)).is_nan());
    // Subnormal round-trip: smallest positive subnormal 2^-24
    let smallest_sub = 2.0f32.powi(-24);
    assert_eq!(f32_to_f16(smallest_sub), 0x0001);
    assert_eq!(f16_to_f32(0x0001), smallest_sub);
}

#[test]
fn apply_rejects_shape_mismatch_bad_dtype_and_tampered_event() {
    let dir = temp_dir("errors");
    let patch_file = dir.join("patch.safetensors");
    fs::write(&patch_file, build_mock_patch_safetensors()).unwrap();

    // Wrong shape [2, 2] instead of [4, 2]
    let bad_shape = dir.join("bad_shape.safetensors");
    fs::write(
        &bad_shape,
        build_safetensors(
            json!({ "model.layers.0.proj.weight": { "dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16] } }),
            &vec![0u8; 16],
        ),
    )
    .unwrap();
    let relay = MockRelay::new();
    let (code, out) = run(
        &[
            "patch",
            "apply",
            patch_file.to_str().unwrap(),
            "--model",
            bad_shape.to_str().unwrap(),
        ],
        &relay,
    );
    assert_eq!(code, 1);
    assert!(out.contains("shape mismatch"), "got: {out}");

    // Unsupported dtype I8
    let bad_dtype = dir.join("bad_dtype.safetensors");
    fs::write(
        &bad_dtype,
        build_safetensors(
            json!({ "model.layers.0.proj.weight": { "dtype": "I8", "shape": [4, 2], "data_offsets": [0, 8] } }),
            &vec![0u8; 8],
        ),
    )
    .unwrap();
    let (code2, out2) = run(
        &[
            "patch",
            "apply",
            patch_file.to_str().unwrap(),
            "--model",
            bad_dtype.to_str().unwrap(),
        ],
        &relay,
    );
    assert_eq!(code2, 1);
    assert!(out2.contains("unsupported target tensor dtype"), "got: {out2}");

    // Tampered event on relay rejected by inspect/export
    let mut secret = [0u8; 32];
    secret[31] = 9;
    let fake_z = zlib_compress(&build_mock_patch_safetensors()).unwrap();
    let bad_ev = finalize_event(
        &EventTemplate {
            kind: WEIGHT_PATCH_EVENT_KIND,
            created_at: 1_700_000_000,
            tags: vec![
                vec!["title".into(), "Tampered".into()],
                vec!["base".into(), "org/model".into()],
                vec!["encoding".into(), "safetensors+zlib+base64".into()],
                vec!["sha256".into(), "0".repeat(64)],
            ],
            content: nf_core::patch::bytes_to_base64(&fake_z),
        },
        &secret,
    );
    let bad_id = bad_ev.id.clone();
    let bad_relay = MockRelay::with_events(vec![bad_ev]);
    let (code3, out3) = run(
        &["patch", "inspect", &bad_id, "--relay", "ws://mock"],
        &bad_relay,
    );
    assert_eq!(code3, 1);
    assert!(out3.contains("SHA-256 mismatch"), "got: {out3}");

    // Usage includes patch and per-command help lists all subcommands
    assert!(nf::usage::usage().contains("patch <subcmd>"));
    let patch_help = nf::usage::command_help("patch").expect("patch help");
    assert!(patch_help.contains("nf patch inspect"));
    assert!(patch_help.contains("nf patch apply"));

    let _ = fs::remove_dir_all(&dir);
}

fn build_mock_glp_gguf() -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let push_str = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    };

    let vec_vals: [f32; 4] = [0.5, -0.5, 0.5, 0.5]; // unit norm = 1.0
    let mut tensor_data = Vec::new();
    for v in vec_vals {
        tensor_data.extend_from_slice(&v.to_le_bytes());
    }
    let mut h = Sha256::new();
    h.update(&tensor_data);
    let content_sha = hex::encode(h.finalize());

    let mut out = Vec::new();
    out.extend_from_slice(b"GGUF");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
    out.extend_from_slice(&8u64.to_le_bytes()); // 8 KVs

    push_str(&mut out, "glp.spec_version");
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());

    push_str(&mut out, "glp.mode");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, "project");

    push_str(&mut out, "glp.hook_point");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, "hc_fold_pre_engram");

    push_str(&mut out, "glp.alpha_default");
    out.extend_from_slice(&6u32.to_le_bytes());
    out.extend_from_slice(&1.5f32.to_le_bytes());

    push_str(&mut out, "glp.base_model");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, "deepseek-ai/DeepSeek-V4.1-Flash-1214");

    push_str(&mut out, "general.name");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, "glp.dsv41-auto-title");

    push_str(&mut out, "general.description");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, "Auto summary from GLP description");

    push_str(&mut out, "glp.content_sha256");
    out.extend_from_slice(&8u32.to_le_bytes());
    push_str(&mut out, &content_sha);

    push_str(&mut out, "direction.1");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&4u64.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());

    let rem = out.len() % 32;
    if rem != 0 {
        out.resize(out.len() + (32 - rem), 0u8);
    }
    out.extend_from_slice(&tensor_data);
    out
}

#[test]
fn cli_glp_gguf_inspect_publish_export_and_apply_hint() {
    let dir = temp_dir("glp-cli");
    let gguf_file = dir.join("vector.gguf");
    let exported_gguf = dir.join("exported.gguf");
    let dummy_model = dir.join("model.safetensors");
    let gguf_bytes = build_mock_glp_gguf();
    fs::write(&gguf_file, &gguf_bytes).unwrap();
    fs::write(&dummy_model, build_model_f32("model.layers.0.proj.weight", 1.0)).unwrap();

    let relay = MockRelay::new();
    let mut secret = [0u8; 32];
    secret[31] = 77;
    let nsec = encode_nsec(&secret);

    // 1. patch inspect local .gguf includes `glp` metadata
    let (code, out) = run(&["patch", "inspect", gguf_file.to_str().unwrap()], &relay);
    assert_eq!(code, 0, "inspect glp file: {out}");
    let insp: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(insp["format"], "glp-gguf");
    assert_eq!(insp["container"], "gguf");
    assert_eq!(insp["glp"]["specVersion"], 3);
    assert_eq!(insp["glp"]["hookPoint"], "hc_fold_pre_engram");
    assert_eq!(insp["glp"]["layerRange"], "L1");

    // 2. patch publish omitting --base, --title, --summary auto-fills from GLP metadata
    let (code_pub, out_pub) = run(
        &[
            "patch",
            "publish",
            gguf_file.to_str().unwrap(),
            "--relay",
            "ws://mock",
            "--nsec",
            &nsec,
        ],
        &relay,
    );
    assert_eq!(code_pub, 0, "publish glp: {out_pub}");
    let pub_json: Value = serde_json::from_str(&out_pub).unwrap();
    assert_eq!(pub_json["ok"], true);
    assert_eq!(pub_json["format"], "glp-gguf");
    assert_eq!(pub_json["baseModelId"], "deepseek-ai/DeepSeek-V4.1-Flash-1214");
    assert_eq!(pub_json["title"], "glp.dsv41-auto-title");
    let event_id = pub_json["eventId"].as_str().unwrap().to_string();

    // 3. patch inspect by event ID includes `glp` metadata & auto summary
    let (code_in, out_in) = run(
        &["patch", "inspect", &event_id, "--relay", "ws://mock"],
        &relay,
    );
    assert_eq!(code_in, 0, "inspect glp nostr: {out_in}");
    let in_json: Value = serde_json::from_str(&out_in).unwrap();
    assert_eq!(in_json["summary"], "Auto summary from GLP description");
    assert_eq!(in_json["glp"]["hiddenSize"], 4);

    // 4. patch export reports encoding "gguf" and ds41ServeHint
    let (code_exp, out_exp) = run(
        &[
            "patch",
            "export",
            &event_id,
            "--out",
            exported_gguf.to_str().unwrap(),
            "--relay",
            "ws://mock",
        ],
        &relay,
    );
    assert_eq!(code_exp, 0, "export glp: {out_exp}");
    let exp_json: Value = serde_json::from_str(&out_exp).unwrap();
    assert_eq!(exp_json["encoding"], "gguf");
    let hint = exp_json["ds41ServeHint"].as_str().unwrap();
    assert!(hint.contains("--glp "), "hint: {hint}");
    assert!(hint.contains("--glp-alpha 1.5"), "hint: {hint}");
    assert!(hint.contains("--glp-dual-model"), "hint: {hint}");
    assert_eq!(fs::read(&exported_gguf).unwrap(), gguf_bytes);

    // 5. patch apply gives helpful zero-weight-repacking message
    let (code_app, out_app) = run(
        &[
            "patch",
            "apply",
            &event_id,
            "--model",
            dummy_model.to_str().unwrap(),
            "--relay",
            "ws://mock",
        ],
        &relay,
    );
    assert_eq!(code_app, 1);
    assert!(out_app.contains("zero weight repacking"), "got: {out_app}");
    assert!(out_app.contains("nf patch export"), "got: {out_app}");
    assert!(out_app.contains("--glp vector.gguf --glp-dual-model"), "got: {out_app}");
    assert!(out_app.contains("ds41-serve"), "got: {out_app}");

    let _ = fs::remove_dir_all(&dir);
}
