//! Nostr-native Weight Patches & QR Micro-Adapters (kind: 2006).
//!
//! Rust parity of `packages/core/src/patch.ts`.
//!
//! Tiny cryptographically signed safetensors weight deltas (rank-1 Q4 patches,
//! micro-LoRAs, steering vectors) fit directly inside a Nostr event (<= 64 KiB
//! zlib-compressed) and — when <= 2,953 bytes compressed — inside a single
//! scannable Version-40 binary QR code for air-gapped / offline distribution.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::{alphabet, Engine};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::event::{finalize_event, verify_event, Event, EventTemplate};

pub const WEIGHT_PATCH_EVENT_KIND: u32 = 2006;

/// Max zlib-compressed payload size allowed in a kind-2006 event (64 KiB).
pub const MAX_PATCH_ZLIB_BYTES: usize = 64 * 1024;

/// Max uncompressed safetensors size (512 KiB zip-bomb safety cap).
pub const MAX_PATCH_RAW_BYTES: usize = 512 * 1024;

/// Max binary payload capacity of a single Version-40 ECC-L QR code.
pub const MAX_QR_BINARY_BYTES: usize = 2953;

pub const PATCH_ENCODING: &str = "safetensors+zlib+base64";

const BASE64_DECODER: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WeightPatchFormat {
    #[serde(rename = "rank1-q4")]
    Rank1Q4,
    #[serde(rename = "lora")]
    Lora,
    #[serde(rename = "steering")]
    Steering,
    #[serde(rename = "safetensors")]
    Safetensors,
}

impl WeightPatchFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WeightPatchFormat::Rank1Q4 => "rank1-q4",
            WeightPatchFormat::Lora => "lora",
            WeightPatchFormat::Steering => "steering",
            WeightPatchFormat::Safetensors => "safetensors",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "rank1-q4" => WeightPatchFormat::Rank1Q4,
            "lora" => WeightPatchFormat::Lora,
            "steering" => WeightPatchFormat::Steering,
            _ => WeightPatchFormat::Safetensors,
        }
    }
}

impl fmt::Display for WeightPatchFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetensorsTensorInfo {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<usize>,
    pub data_offsets: [usize; 2],
    pub byte_length: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rank1LayerDescriptor {
    pub layer: String,
    pub out_dim: usize,
    pub in_dim: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scales: Option<[f32; 3]>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedSafetensorsHeader {
    pub header_byte_length: usize,
    pub data_byte_length: usize,
    pub total_byte_length: usize,
    pub metadata: BTreeMap<String, String>,
    pub tensors: Vec<SafetensorsTensorInfo>,
    pub layers: Vec<String>,
    pub format: WeightPatchFormat,
    /// Extracted rank-1 Q4 layer descriptors when `format == WeightPatchFormat::Rank1Q4`.
    pub rank1_layers: Vec<Rank1LayerDescriptor>,
}

#[derive(Debug, Clone, Default)]
pub struct WeightPatchInput {
    pub title: String,
    /// Target base model repo ID (e.g. "moonshotai/Kimi-K3", "Qwen/Qwen3.8-27B").
    pub base_model_id: String,
    /// Optional NostrFace archive v1/v2 infohash (`x` tag).
    pub base_info_hash_hex: Option<String>,
    /// Optional kind-2003 event id (`e` tag).
    pub base_event_id: Option<String>,
    /// Human-readable summary/description of what this weight patch does.
    pub summary: Option<String>,
    /// Optional extra tags (e.g. ["abliterated", "coding", "kimi-k3"]).
    pub tags: Vec<String>,
    /// Raw uncompressed `.safetensors` bytes.
    pub safetensors_bytes: Option<Vec<u8>>,
    /// Pre-compressed RFC 1950 zlib bytes (takes precedence over `safetensors_bytes` if both set).
    pub zlib_bytes: Option<Vec<u8>>,
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedWeightPatchEvent {
    pub event: Event,
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub title: String,
    pub base_model_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_info_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_event_id: Option<String>,
    pub format: WeightPatchFormat,
    pub encoding: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zlib_sha256: Option<String>,
    pub raw_size: usize,
    pub zlib_size: usize,
    pub qr_ready: bool,
    pub layers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub tags: Vec<String>,
    /// Base64-encoded zlib payload stored in `event.content`.
    pub payload_base64: String,
}

#[derive(Debug, Clone)]
pub struct InspectedWeightPatch {
    pub safetensors_bytes: Vec<u8>,
    pub zlib_bytes: Vec<u8>,
    pub header: ParsedSafetensorsHeader,
    pub sha256: String,
    pub zlib_sha256: String,
    pub qr_ready: bool,
}

#[derive(Debug, Clone)]
pub struct WeightPatchEventBuild {
    pub template: EventTemplate,
    pub header: ParsedSafetensorsHeader,
    pub sha256: String,
    pub zlib_sha256: String,
    pub raw_size: usize,
    pub zlib_size: usize,
    pub qr_ready: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedWeightPatch {
    pub safetensors_bytes: Vec<u8>,
    pub zlib_bytes: Vec<u8>,
    pub header: ParsedSafetensorsHeader,
}

// ---------------------------------------------------------------------------
// Base64, SHA-256 & RFC 1950 zlib helpers
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn is_hex_lower_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn bytes_to_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn base64_to_bytes(b64: &str) -> Result<Vec<u8>, String> {
    let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 == 1 {
        return Err("Invalid base64 payload".into());
    }
    let bytes = clean.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return Err("Invalid base64 payload".into());
    }
    let body = &bytes[..bytes.len() - pad];
    if !body
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err("Invalid base64 payload".into());
    }
    if pad > 0 && bytes.len() % 4 != 0 {
        return Err("Invalid base64 payload".into());
    }
    BASE64_DECODER
        .decode(bytes)
        .map_err(|_| "Invalid base64 payload".to_string())
}

pub fn is_zlib_header(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    // RFC 1950: compression method 8 (deflate), CINFO <= 7, (CMF*256 + FLG) % 31 === 0
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | (flg as u16)) % 31 == 0
}

/// Compress raw bytes with RFC 1950 zlib.
pub fn zlib_compress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(bytes)
        .map_err(|e| format!("Failed to compress zlib payload: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("Failed to finalize zlib payload: {e}"))
}

/// Decompress RFC 1950 zlib bytes with a hard `max_bytes` zip-bomb guard.
pub fn zlib_decompress(bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    if !is_zlib_header(bytes) {
        return Err("Input does not have a valid RFC 1950 zlib header".into());
    }
    let decoder = ZlibDecoder::new(bytes);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("Failed to decompress zlib payload: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!("Payload exceeds max size ({max_bytes} bytes)"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Safetensors header inspection & format classification
// ---------------------------------------------------------------------------

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let slen = s.len();
    let suflen = suffix.len();
    if slen >= suflen && s.is_char_boundary(slen - suflen) {
        let tail = &s[slen - suflen..];
        if tail.eq_ignore_ascii_case(suffix) {
            return Some(&s[..slen - suflen]);
        }
    }
    None
}

fn extract_layer_name(tensor_name: &str) -> String {
    let mut s = tensor_name;
    // Step 1: /::(u_q4|v_q4|scales|u|v|alpha|weight|bias)$/i
    for suffix in [
        "::u_q4",
        "::v_q4",
        "::scales",
        "::u",
        "::v",
        "::alpha",
        "::weight",
        "::bias",
    ] {
        if let Some(stripped) = strip_suffix_ci(s, suffix) {
            s = stripped;
            break;
        }
    }
    // Step 2: /\.(lora_[ab]|lora_down|lora_up|alpha)(\.weight)?$/i
    for suffix in [
        ".lora_a.weight",
        ".lora_b.weight",
        ".lora_down.weight",
        ".lora_up.weight",
        ".alpha.weight",
        ".lora_a",
        ".lora_b",
        ".lora_down",
        ".lora_up",
        ".alpha",
    ] {
        if let Some(stripped) = strip_suffix_ci(s, suffix) {
            s = stripped;
            break;
        }
    }
    // Step 3: /\.(weight|bias)$/i
    for suffix in [".weight", ".bias"] {
        if let Some(stripped) = strip_suffix_ci(s, suffix) {
            s = stripped;
            break;
        }
    }
    s.to_string()
}

fn is_lora_tensor_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("lora_a")
        || lower.contains("lora_b")
        || lower.contains("lora_down")
        || lower.contains("lora_up")
}

fn safetensors_dtype_bytes(dtype: &str) -> Option<usize> {
    match dtype.to_ascii_uppercase().as_str() {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => Some(1),
        "F16" | "BF16" | "I16" | "U16" => Some(2),
        "F32" | "I32" | "U32" => Some(4),
        "F64" | "I64" | "U64" => Some(8),
        _ => None,
    }
}

/// Strictly parse and validate a `.safetensors` binary header and classify
/// its patch format (`rank1-q4`, `lora`, `steering`, or generic `safetensors`).
pub fn parse_safetensors_header(raw: &[u8]) -> Result<ParsedSafetensorsHeader, String> {
    if raw.len() < 10 {
        return Err("Safetensors payload too short".into());
    }
    let lo = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let hi = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if hi != 0 || lo == 0 || lo > 256 * 1024 || 8 + lo > raw.len() {
        return Err("Invalid safetensors header length".into());
    }
    let header_text = std::str::from_utf8(&raw[8..8 + lo])
        .map_err(|e| format!("Invalid UTF-8 in safetensors header: {e}"))?;
    let parsed: Value = serde_json::from_str(header_text)
        .map_err(|e| format!("Invalid JSON in safetensors header: {e}"))?;
    let Some(map) = parsed.as_object() else {
        return Err("Safetensors header must be a JSON object".into());
    };

    let data_byte_length = raw.len() - 8 - lo;
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();
    let mut tensors: Vec<SafetensorsTensorInfo> = Vec::new();
    let mut layers: Vec<String> = Vec::new();
    let mut layer_seen: HashSet<String> = HashSet::new();

    for (name, val) in map {
        if name == "__metadata__" {
            if let Some(meta_obj) = val.as_object() {
                for (mk, mv) in meta_obj {
                    if let Some(s) = mv.as_str() {
                        metadata.insert(mk.clone(), s.to_string());
                    }
                }
            }
            continue;
        }
        let Some(t) = val.as_object() else {
            return Err(format!("Invalid tensor entry \"{name}\""));
        };
        let dtype = t
            .get("dtype")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let shape: Option<Vec<usize>> = t.get("shape").and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter()
                .map(|n| n.as_u64().and_then(|u| usize::try_from(u).ok()))
                .collect()
        });
        let offsets: Option<[usize; 2]> = t
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                if arr.len() != 2 {
                    return None;
                }
                let start = arr[0].as_u64().and_then(|u| usize::try_from(u).ok())?;
                let end = arr[1].as_u64().and_then(|u| usize::try_from(u).ok())?;
                if end >= start && end <= data_byte_length {
                    Some([start, end])
                } else {
                    None
                }
            });

        let (Some(dtype), Some(shape), Some(offsets)) = (dtype, shape, offsets) else {
            return Err(format!("Malformed safetensors descriptor for \"{name}\""));
        };
        let Some(elem_bytes) = safetensors_dtype_bytes(&dtype) else {
            return Err(format!("Unsupported safetensors dtype \"{dtype}\" for \"{name}\""));
        };
        let byte_length = offsets[1] - offsets[0];
        let mut elem_count = 1usize;
        for &dim in &shape {
            elem_count = elem_count
                .checked_mul(dim)
                .ok_or_else(|| format!("Safetensors shape overflow for \"{name}\""))?;
        }
        let expected_bytes = elem_count
            .checked_mul(elem_bytes)
            .ok_or_else(|| format!("Safetensors byte size overflow for \"{name}\""))?;
        if expected_bytes != byte_length {
            return Err(format!(
                "Safetensors byte length mismatch for \"{name}\" (shape*{dtype}={expected_bytes}, offsets={byte_length})"
            ));
        }
        tensors.push(SafetensorsTensorInfo {
            name: name.clone(),
            dtype: dtype.to_ascii_uppercase(),
            shape,
            data_offsets: offsets,
            byte_length,
        });
        let layer = extract_layer_name(name);
        if !layer.is_empty() && layer_seen.insert(layer.clone()) {
            layers.push(layer);
        }
    }

    if tensors.is_empty() {
        return Err("Safetensors file contains no tensors".into());
    }

    let mut non_empty: Vec<&SafetensorsTensorInfo> =
        tensors.iter().filter(|t| t.byte_length > 0).collect();
    non_empty.sort_by_key(|t| t.data_offsets[0]);
    for win in non_empty.windows(2) {
        if win[1].data_offsets[0] < win[0].data_offsets[1] {
            return Err(format!(
                "Overlapping safetensors data_offsets between \"{}\" and \"{}\"",
                win[0].name, win[1].name
            ));
        }
    }

    // Detect rank1-q4 triplets (`<layer>::u_q4`, `<layer>::v_q4`, `<layer>::scales`)
    let by_name: HashMap<&str, &SafetensorsTensorInfo> =
        tensors.iter().map(|t| (t.name.as_str(), t)).collect();
    let mut rank1_layers: Vec<Rank1LayerDescriptor> = Vec::new();
    let data_start = 8 + lo;
    for layer in &layers {
        let u_key = format!("{layer}::u_q4");
        let v_key = format!("{layer}::v_q4");
        let sc_key = format!("{layer}::scales");
        if let (Some(u), Some(v)) = (by_name.get(u_key.as_str()), by_name.get(v_key.as_str())) {
            if u.shape.len() == 1 && v.shape.len() == 1 {
                let mut scales: Option<[f32; 3]> = None;
                if let Some(sc) = by_name.get(sc_key.as_str()) {
                    if sc.dtype == "F32" && sc.byte_length >= 12 {
                        let s_off = data_start + sc.data_offsets[0];
                        if s_off + 12 <= raw.len() {
                            let s0 = f32::from_le_bytes([
                                raw[s_off],
                                raw[s_off + 1],
                                raw[s_off + 2],
                                raw[s_off + 3],
                            ]);
                            let s1 = f32::from_le_bytes([
                                raw[s_off + 4],
                                raw[s_off + 5],
                                raw[s_off + 6],
                                raw[s_off + 7],
                            ]);
                            let s2 = f32::from_le_bytes([
                                raw[s_off + 8],
                                raw[s_off + 9],
                                raw[s_off + 10],
                                raw[s_off + 11],
                            ]);
                            scales = Some([s0, s1, s2]);
                        }
                    }
                }
                let (Some(out_dim), Some(in_dim)) =
                    (u.shape[0].checked_mul(2), v.shape[0].checked_mul(2))
                else {
                    return Err(format!("Rank-1 layer dimension overflow for \"{layer}\""));
                };
                rank1_layers.push(Rank1LayerDescriptor {
                    layer: layer.clone(),
                    out_dim,
                    in_dim,
                    scales,
                });
            }
        }
    }

    let format = if !rank1_layers.is_empty() {
        WeightPatchFormat::Rank1Q4
    } else if tensors.iter().any(|t| is_lora_tensor_name(&t.name)) {
        WeightPatchFormat::Lora
    } else if tensors.iter().all(|t| t.shape.len() == 1) {
        WeightPatchFormat::Steering
    } else {
        WeightPatchFormat::Safetensors
    };

    Ok(ParsedSafetensorsHeader {
        header_byte_length: lo,
        data_byte_length,
        total_byte_length: raw.len(),
        metadata,
        tensors,
        layers,
        format,
        rank1_layers,
    })
}

/// Unpack a packed 4-bit unsigned nibble vector (`U8[N]` -> `Vec<f32>` of length `2*N`)
/// where each byte holds two signed-centered 4-bit integers `(nibble - 8) * scale`.
pub fn dequantize_q4_nibble_vector(packed: &[u8], scale: f32) -> Vec<f32> {
    let mut out = Vec::with_capacity(packed.len() * 2);
    for &b in packed {
        let lo = ((b & 0x0f) as i32 - 8) as f32;
        let hi = (((b >> 4) & 0x0f) as i32 - 8) as f32;
        out.push(lo * scale);
        out.push(hi * scale);
    }
    out
}

/// Decode a raw (safetensors) or zlib-compressed patch payload and inspect its
/// header, SHA-256 digests, and QR eligibility.
pub fn inspect_weight_patch_bytes(input_bytes: &[u8]) -> Result<InspectedWeightPatch, String> {
    let (safetensors_bytes, zlib_bytes) = if is_zlib_header(input_bytes) {
        if input_bytes.len() > MAX_PATCH_ZLIB_BYTES {
            return Err(format!(
                "Compressed patch exceeds max {MAX_PATCH_ZLIB_BYTES} bytes"
            ));
        }
        let raw = zlib_decompress(input_bytes, MAX_PATCH_RAW_BYTES)?;
        (raw, input_bytes.to_vec())
    } else {
        if input_bytes.len() > MAX_PATCH_RAW_BYTES {
            return Err(format!(
                "Safetensors patch exceeds max {MAX_PATCH_RAW_BYTES} bytes"
            ));
        }
        let compressed = zlib_compress(input_bytes)?;
        if compressed.len() > MAX_PATCH_ZLIB_BYTES {
            return Err(format!(
                "Compressed patch ({} B) exceeds max {MAX_PATCH_ZLIB_BYTES} bytes",
                compressed.len()
            ));
        }
        (input_bytes.to_vec(), compressed)
    };

    let header = parse_safetensors_header(&safetensors_bytes)?;
    let raw_digest = sha256_hex(&safetensors_bytes);
    let zlib_digest = sha256_hex(&zlib_bytes);
    let qr_ready = zlib_bytes.len() <= MAX_QR_BINARY_BYTES;

    Ok(InspectedWeightPatch {
        safetensors_bytes,
        zlib_bytes,
        header,
        sha256: raw_digest,
        zlib_sha256: zlib_digest,
        qr_ready,
    })
}

// ---------------------------------------------------------------------------
// kind: 2006 Nostr event builders & strict parser
// ---------------------------------------------------------------------------

/// Build an unsigned kind-2006 `EventTemplate` from raw safetensors or zlib bytes.
pub fn build_weight_patch_event_template(
    input: &WeightPatchInput,
) -> Result<WeightPatchEventBuild, String> {
    let title = input.title.trim();
    let base_model_id = input.base_model_id.trim();
    if title.is_empty() {
        return Err("Weight patch requires a non-empty title".into());
    }
    if base_model_id.is_empty() {
        return Err("Weight patch requires a baseModelId (e.g. org/model)".into());
    }

    let source_bytes = input
        .zlib_bytes
        .as_deref()
        .or(input.safetensors_bytes.as_deref());
    let Some(source_bytes) = source_bytes else {
        return Err("Weight patch requires safetensorsBytes or zlibBytes".into());
    };
    if source_bytes.is_empty() {
        return Err("Weight patch requires safetensorsBytes or zlibBytes".into());
    }

    let inspected = inspect_weight_patch_bytes(source_bytes)?;
    let payload_base64 = bytes_to_base64(&inspected.zlib_bytes);

    let mut tags: Vec<Vec<String>> = vec![
        vec!["title".into(), title.to_string()],
        vec!["base".into(), base_model_id.to_string()],
        vec!["format".into(), inspected.header.format.as_str().to_string()],
        vec!["encoding".into(), PATCH_ENCODING.to_string()],
        vec!["sha256".into(), inspected.sha256.clone()],
        vec!["zsha256".into(), inspected.zlib_sha256.clone()],
        vec![
            "size".into(),
            inspected.safetensors_bytes.len().to_string(),
        ],
        vec!["zsize".into(), inspected.zlib_bytes.len().to_string()],
    ];

    if let Some(raw_hash) = input.base_info_hash_hex.as_deref() {
        if !raw_hash.is_empty() {
            let h = raw_hash.trim().to_ascii_lowercase();
            if !is_hex_lower_len(&h, 40) && !is_hex_lower_len(&h, 64) {
                return Err(format!("Invalid baseInfoHashHex \"{raw_hash}\""));
            }
            tags.push(vec!["x".into(), h]);
        }
    }
    if let Some(raw_eid) = input.base_event_id.as_deref() {
        if !raw_eid.is_empty() {
            let eid = raw_eid.trim().to_ascii_lowercase();
            if !is_hex_lower_len(&eid, 64) {
                return Err(format!("Invalid baseEventId \"{raw_eid}\""));
            }
            tags.push(vec!["e".into(), eid]);
        }
    }
    if let Some(summary) = input.summary.as_deref() {
        let trimmed = summary.trim();
        if !trimmed.is_empty() {
            let clipped: String = trimmed.chars().take(500).collect();
            tags.push(vec!["summary".into(), clipped]);
        }
    }
    for layer in inspected.header.layers.iter().take(32) {
        tags.push(vec!["layer".into(), layer.clone()]);
    }

    let mut tag_list: Vec<String> = Vec::new();
    let mut tag_seen: HashSet<String> = HashSet::new();
    let mut push_t = |val: String| {
        if tag_seen.insert(val.clone()) {
            tag_list.push(val);
        }
    };
    push_t("weight-patch".into());
    push_t(inspected.header.format.as_str().to_string());
    if inspected.qr_ready {
        push_t("qr-ready".into());
    }
    for t in &input.tags {
        let clean = t.trim().to_lowercase();
        if !clean.is_empty() && clean.chars().count() <= 48 {
            push_t(clean);
        }
    }
    for t in tag_list {
        tags.push(vec!["t".into(), t]);
    }

    let template = EventTemplate {
        kind: WEIGHT_PATCH_EVENT_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags,
        content: payload_base64,
    };

    let raw_size = inspected.safetensors_bytes.len();
    let zlib_size = inspected.zlib_bytes.len();
    Ok(WeightPatchEventBuild {
        template,
        header: inspected.header,
        sha256: inspected.sha256,
        zlib_sha256: inspected.zlib_sha256,
        raw_size,
        zlib_size,
        qr_ready: inspected.qr_ready,
    })
}

/// Create and sign a kind-2006 weight patch event with a local secret key.
pub fn create_weight_patch_event(
    input: &WeightPatchInput,
    secret_key: &[u8; 32],
) -> Result<Event, String> {
    let built = build_weight_patch_event_template(input)?;
    Ok(finalize_event(&built.template, secret_key))
}

/// Synchronous structural & signature validator for kind-2006 events (used by
/// relays at ingest and clients on load). Verifies signature, tags, base64,
/// RFC 1950 zlib header, and compressed size cap.
pub fn parse_weight_patch_event(event: &Event) -> Option<ParsedWeightPatchEvent> {
    parse_weight_patch_event_with_opts(event, false)
}

pub fn parse_weight_patch_event_with_opts(
    event: &Event,
    skip_signature_verification: bool,
) -> Option<ParsedWeightPatchEvent> {
    if event.kind != WEIGHT_PATCH_EVENT_KIND {
        return None;
    }
    if !skip_signature_verification && !verify_event(event) {
        return None;
    }

    let tag_val = |name: &str| -> Option<&str> {
        event
            .tags
            .iter()
            .find(|t| t.len() >= 2 && t[0] == name)
            .map(|t| t[1].trim())
    };

    let title = tag_val("title").filter(|s| !s.is_empty())?.to_string();
    let base_model_id = tag_val("base").filter(|s| !s.is_empty())?.to_string();
    let encoding = tag_val("encoding")?;
    let sha = tag_val("sha256")?.to_ascii_lowercase();
    if encoding != PATCH_ENCODING || !is_hex_lower_len(&sha, 64) {
        return None;
    }

    let zlib_bytes = base64_to_bytes(&event.content).ok()?;
    if zlib_bytes.is_empty() || zlib_bytes.len() > MAX_PATCH_ZLIB_BYTES {
        return None;
    }
    if !is_zlib_header(&zlib_bytes) {
        return None;
    }

    let raw_size = tag_val("size")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0 && n <= MAX_PATCH_RAW_BYTES)
        .unwrap_or(0);

    let zlib_sha256 = tag_val("zsha256")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_lower_len(s, 64));

    let base_info_hash_hex = tag_val("x")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_lower_len(s, 40) || is_hex_lower_len(s, 64));

    let base_event_id = tag_val("e")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_lower_len(s, 64));

    let format = WeightPatchFormat::from_str_lossy(tag_val("format").unwrap_or("safetensors"));

    let layers: Vec<String> = event
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "layer" && !t[1].trim().is_empty())
        .map(|t| t[1].trim().to_string())
        .collect();

    let tags: Vec<String> = event
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "t" && !t[1].trim().is_empty())
        .map(|t| t[1].trim().to_string())
        .collect();

    let summary = tag_val("summary")
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let payload_base64: String = event
        .content
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();

    Some(ParsedWeightPatchEvent {
        event: event.clone(),
        id: event.id.clone(),
        pubkey: event.pubkey.clone(),
        created_at: event.created_at,
        title,
        base_model_id,
        base_info_hash_hex,
        base_event_id,
        format,
        encoding: encoding.to_string(),
        sha256: sha,
        zlib_sha256,
        raw_size,
        zlib_size: zlib_bytes.len(),
        qr_ready: zlib_bytes.len() <= MAX_QR_BINARY_BYTES,
        layers,
        summary,
        tags,
        payload_base64,
    })
}

/// Full verification of a parsed kind-2006 event: checks optional compressed
/// SHA-256, decompresses zlib (bounded by `MAX_PATCH_RAW_BYTES`), verifies raw
/// SHA-256 against the signed tag, and parses the safetensors header.
pub fn decode_and_verify_weight_patch(
    parsed: &ParsedWeightPatchEvent,
) -> Result<VerifiedWeightPatch, String> {
    let zlib_bytes = base64_to_bytes(&parsed.payload_base64)?;
    if let Some(expected_z) = &parsed.zlib_sha256 {
        let z_digest = sha256_hex(&zlib_bytes);
        if z_digest != *expected_z {
            return Err(format!(
                "Compressed patch SHA-256 mismatch: expected {expected_z}, got {z_digest}"
            ));
        }
    }
    let safetensors_bytes = zlib_decompress(&zlib_bytes, MAX_PATCH_RAW_BYTES)?;
    let raw_digest = sha256_hex(&safetensors_bytes);
    if raw_digest != parsed.sha256 {
        return Err(format!(
            "Safetensors SHA-256 mismatch: expected {}, got {raw_digest}",
            parsed.sha256
        ));
    }
    let header = parse_safetensors_header(&safetensors_bytes)?;
    Ok(VerifiedWeightPatch {
        safetensors_bytes,
        zlib_bytes,
        header,
    })
}
