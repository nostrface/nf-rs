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

/// Max zlib-compressed payload size allowed in a kind-2006 safetensors event (64 KiB).
pub const MAX_PATCH_ZLIB_BYTES: usize = 64 * 1024;

/// Max uncompressed safetensors size (512 KiB zip-bomb safety cap).
pub const MAX_PATCH_RAW_BYTES: usize = 512 * 1024;

/// Max zlib-compressed payload size allowed in a kind-2006 Weightless GLP GGUF event (1.375 MiB; fits inside 2 MiB relay frame after base64).
pub const MAX_GLP_PATCH_ZLIB_BYTES: usize = 1408 * 1024;

/// Max uncompressed Weightless GLP GGUF size (2 MiB zip-bomb safety cap).
pub const MAX_GLP_PATCH_RAW_BYTES: usize = 2 * 1024 * 1024;

/// Max binary payload capacity of a single Version-40 ECC-L QR code.
pub const MAX_QR_BINARY_BYTES: usize = 2953;

pub const PATCH_ENCODING: &str = "safetensors+zlib+base64";
pub const GLP_GGUF_ENCODING: &str = "gguf+zlib+base64";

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
    #[serde(rename = "glp-gguf")]
    GlpGguf,
    #[serde(rename = "safetensors")]
    Safetensors,
}

impl WeightPatchFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WeightPatchFormat::Rank1Q4 => "rank1-q4",
            WeightPatchFormat::Lora => "lora",
            WeightPatchFormat::Steering => "steering",
            WeightPatchFormat::GlpGguf => "glp-gguf",
            WeightPatchFormat::Safetensors => "safetensors",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "rank1-q4" => WeightPatchFormat::Rank1Q4,
            "lora" => WeightPatchFormat::Lora,
            "steering" => WeightPatchFormat::Steering,
            "glp-gguf" => WeightPatchFormat::GlpGguf,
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

fn default_container() -> String {
    "safetensors".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedGlpMetadata {
    pub spec_version: u32,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpha_default: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rank: Option<u32>,
    pub hidden_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub layer_indices: Vec<u32>,
    pub layer_range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    pub computed_content_sha256: String,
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
    /// Container format: `"safetensors"` or `"gguf"`.
    #[serde(default = "default_container")]
    pub container: String,
    /// Weightless GLP GGUF v3 metadata when `format == WeightPatchFormat::GlpGguf`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp: Option<ParsedGlpMetadata>,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_hook: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_alpha: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_hidden: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_layers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glp_content_sha256: Option<String>,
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
        container: default_container(),
        glp: None,
    })
}

// ---------------------------------------------------------------------------
// Weightless GLP GGUF v3 header parser & cryptographic validator
// ---------------------------------------------------------------------------

const MAX_GGUF_TENSORS: u64 = 512;
const MAX_GGUF_KVS: u64 = 2048;
const MAX_GGUF_STRING_BYTES: u64 = 65_536;
const MAX_GGUF_ARRAY_LEN: u64 = 8_192;
const MAX_GGUF_ALIGNMENT: usize = 65_536;
const DEFAULT_GGUF_ALIGNMENT: usize = 32;
const MAX_GGUF_ARRAY_DEPTH: usize = 4;

/// Returns true when `bytes` begins with the 4-byte `"GGUF"` magic header.
pub fn is_gguf_header(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"GGUF"
}

struct GgufCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> GgufCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "GGUF offset overflow".to_string())?;
        if end > self.buf.len() {
            return Err("Unexpected EOF while parsing GGUF header".into());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_i8(&mut self) -> Result<i8, String> {
        Ok(self.read_u8()? as i8)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_i16(&mut self) -> Result<i16, String> {
        let b = self.read_bytes(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        let b = self.read_bytes(4)?;
        Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f64(&mut self) -> Result<f64, String> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("Invalid GGUF bool value: {other}")),
        }
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u64()?;
        if len > MAX_GGUF_STRING_BYTES {
            return Err(format!(
                "GGUF string length ({len}) exceeds max {MAX_GGUF_STRING_BYTES}"
            ));
        }
        let len_usize = usize::try_from(len).map_err(|_| "GGUF string length overflow")?;
        let bytes = self.read_bytes(len_usize)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| format!("Invalid UTF-8 in GGUF string: {e}"))
    }

    fn read_value(&mut self, value_type: u32, depth: usize) -> Result<GgufValue, String> {
        match value_type {
            0 => Ok(GgufValue::U8(self.read_u8()?)),
            1 => Ok(GgufValue::I8(self.read_i8()?)),
            2 => Ok(GgufValue::U16(self.read_u16()?)),
            3 => Ok(GgufValue::I16(self.read_i16()?)),
            4 => Ok(GgufValue::U32(self.read_u32()?)),
            5 => Ok(GgufValue::I32(self.read_i32()?)),
            6 => Ok(GgufValue::F32(self.read_f32()?)),
            7 => Ok(GgufValue::Bool(self.read_bool()?)),
            8 => Ok(GgufValue::String(self.read_string()?)),
            9 => {
                if depth >= MAX_GGUF_ARRAY_DEPTH {
                    return Err("GGUF array nesting exceeds max depth".into());
                }
                let elem_type = self.read_u32()?;
                let count = self.read_u64()?;
                if count > MAX_GGUF_ARRAY_LEN {
                    return Err(format!(
                        "GGUF array length ({count}) exceeds max {MAX_GGUF_ARRAY_LEN}"
                    ));
                }
                let count_usize =
                    usize::try_from(count).map_err(|_| "GGUF array length overflow")?;
                let mut items = Vec::with_capacity(count_usize.min(256));
                for _ in 0..count_usize {
                    items.push(self.read_value(elem_type, depth + 1)?);
                }
                Ok(GgufValue::Array(items))
            }
            10 => Ok(GgufValue::U64(self.read_u64()?)),
            11 => Ok(GgufValue::I64(self.read_i64()?)),
            12 => Ok(GgufValue::F64(self.read_f64()?)),
            other => Err(format!("Unsupported GGUF KV value type: {other}")),
        }
    }
}

#[derive(Debug, Clone)]
enum GgufValue {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    String(String),
    Array(Vec<GgufValue>),
    U64(u64),
    I64(i64),
    F64(f64),
}

impl GgufValue {
    fn as_u64(&self) -> Option<u64> {
        match *self {
            GgufValue::U8(v) => Some(v as u64),
            GgufValue::I8(v) if v >= 0 => Some(v as u64),
            GgufValue::U16(v) => Some(v as u64),
            GgufValue::I16(v) if v >= 0 => Some(v as u64),
            GgufValue::U32(v) => Some(v as u64),
            GgufValue::I32(v) if v >= 0 => Some(v as u64),
            GgufValue::U64(v) => Some(v),
            GgufValue::I64(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }

    fn as_f32(&self) -> Option<f32> {
        match *self {
            GgufValue::F32(v) => Some(v),
            GgufValue::F64(v) if v.is_finite() => Some(v as f32),
            GgufValue::U8(v) => Some(v as f32),
            GgufValue::I8(v) => Some(v as f32),
            GgufValue::U16(v) => Some(v as f32),
            GgufValue::I16(v) => Some(v as f32),
            GgufValue::U32(v) => Some(v as f32),
            GgufValue::I32(v) => Some(v as f32),
            GgufValue::U64(v) => Some(v as f32),
            GgufValue::I64(v) => Some(v as f32),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            GgufValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn to_metadata_string(&self) -> String {
        match self {
            GgufValue::U8(v) => v.to_string(),
            GgufValue::I8(v) => v.to_string(),
            GgufValue::U16(v) => v.to_string(),
            GgufValue::I16(v) => v.to_string(),
            GgufValue::U32(v) => v.to_string(),
            GgufValue::I32(v) => v.to_string(),
            GgufValue::F32(v) => v.to_string(),
            GgufValue::Bool(v) => v.to_string(),
            GgufValue::String(s) => s.clone(),
            GgufValue::Array(items) => items
                .iter()
                .map(GgufValue::to_metadata_string)
                .collect::<Vec<_>>()
                .join(","),
            GgufValue::U64(v) => v.to_string(),
            GgufValue::I64(v) => v.to_string(),
            GgufValue::F64(v) => v.to_string(),
        }
    }
}

fn parse_strict_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_glp_tensor_layer(name: &str) -> Option<u32> {
    if let Some(rest) = name.strip_prefix("direction.") {
        return parse_strict_u32(rest);
    }
    if let Some(mid) = name
        .strip_prefix("glp.layer.")
        .and_then(|s| s.strip_suffix(".direction"))
    {
        return parse_strict_u32(mid);
    }
    if let Some(mid) = name
        .strip_prefix("glp.layers.")
        .and_then(|s| s.strip_suffix(".direction"))
    {
        return parse_strict_u32(mid);
    }
    if let Some(mid) = name
        .strip_prefix("blk.")
        .and_then(|s| s.strip_suffix(".glp.direction"))
    {
        return parse_strict_u32(mid);
    }
    if let Some(mid) = name
        .strip_prefix("layer.")
        .and_then(|s| s.strip_suffix(".direction"))
    {
        return parse_strict_u32(mid);
    }
    None
}

fn format_glp_layer_range(sorted_layers: &[u32]) -> String {
    if sorted_layers.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    let mut start = sorted_layers[0];
    let mut prev = start;
    for &layer in &sorted_layers[1..] {
        if layer == prev.saturating_add(1) {
            prev = layer;
        } else {
            if start == prev {
                parts.push(format!("L{start}"));
            } else {
                parts.push(format!("L{start}-{prev}"));
            }
            start = layer;
            prev = layer;
        }
    }
    if start == prev {
        parts.push(format!("L{start}"));
    } else {
        parts.push(format!("L{start}-{prev}"));
    }
    parts.join(",")
}

/// Strictly parse and validate a Weightless GLP GGUF v3 binary file.
///
/// Validates GGUF v3 header bounds, KV types `0..=12`, GLP metadata constraints,
/// per-layer F32 direction tensor shapes/spans, finiteness, unit L2 norm
/// (`|norm - 1.0| <= 1e-3`), `glp.layer_ids_zero_based`, and canonical SHA-256
/// over raw F32 tensor bytes in ascending layer index order.
pub fn parse_glp_gguf_header(raw: &[u8]) -> Result<ParsedSafetensorsHeader, String> {
    if raw.len() < 24 || !is_gguf_header(raw) {
        return Err("Invalid GGUF header magic or length".into());
    }
    let mut cur = GgufCursor::new(raw);
    let _magic = cur.read_bytes(4)?;
    let version = cur.read_u32()?;
    if version != 3 {
        return Err(format!("Unsupported GGUF version {version} (expected 3)"));
    }
    let tensor_count = cur.read_u64()?;
    if tensor_count == 0 || tensor_count > MAX_GGUF_TENSORS {
        return Err(format!(
            "Invalid GGUF tensor count {tensor_count} (expected 1..={MAX_GGUF_TENSORS})"
        ));
    }
    let kv_count = cur.read_u64()?;
    if kv_count > MAX_GGUF_KVS {
        return Err(format!(
            "GGUF KV count ({kv_count}) exceeds max {MAX_GGUF_KVS}"
        ));
    }

    let mut kv_map: BTreeMap<String, GgufValue> = BTreeMap::new();
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..kv_count {
        let key = cur.read_string()?;
        let value_type = cur.read_u32()?;
        let value = cur.read_value(value_type, 0)?;
        metadata.insert(key.clone(), value.to_metadata_string());
        kv_map.insert(key, value);
    }

    // Alignment (default 32; must be non-zero power of 2 <= 65536)
    let alignment = match kv_map.get("general.alignment") {
        Some(v) => {
            let a = v
                .as_usize()
                .ok_or_else(|| "Invalid general.alignment KV type".to_string())?;
            if a == 0 || !a.is_power_of_two() || a > MAX_GGUF_ALIGNMENT {
                return Err(format!(
                    "Invalid general.alignment {a} (must be power of 2 in 1..={MAX_GGUF_ALIGNMENT})"
                ));
            }
            a
        }
        None => DEFAULT_GGUF_ALIGNMENT,
    };

    // glp.spec_version / glp.version in 1..=3 (no conflict)
    let spec_ver_kv = match kv_map.get("glp.spec_version") {
        Some(v) => {
            let n = v
                .as_u32()
                .ok_or_else(|| "Invalid glp.spec_version value".to_string())?;
            if !(1..=3).contains(&n) {
                return Err(format!(
                    "Unsupported glp.spec_version {n} (expected 1..=3)"
                ));
            }
            Some(n)
        }
        None => None,
    };
    let ver_kv = match kv_map.get("glp.version") {
        Some(v) => {
            let n = v
                .as_u32()
                .ok_or_else(|| "Invalid glp.version value".to_string())?;
            if !(1..=3).contains(&n) {
                return Err(format!("Unsupported glp.version {n} (expected 1..=3)"));
            }
            Some(n)
        }
        None => None,
    };
    let spec_version = match (spec_ver_kv, ver_kv) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "Conflicting glp.spec_version ({a}) and glp.version ({b})"
            ));
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err("Missing required glp.spec_version or glp.version metadata".into());
        }
    };

    // glp.mode (default "project", must be "project")
    let mode = match kv_map.get("glp.mode") {
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "glp.mode must be a string".to_string())?
                .trim();
            if s != "project" {
                return Err(format!("Unsupported glp.mode \"{s}\" (expected \"project\")"));
            }
            s.to_string()
        }
        None => "project".to_string(),
    };

    // glp.alpha_default / glp.alpha if present: finite in [0.0, 8.0]
    let parse_alpha = |key: &str| -> Result<Option<f32>, String> {
        match kv_map.get(key) {
            Some(v) => {
                let a = v
                    .as_f32()
                    .ok_or_else(|| format!("Invalid {key} numeric value"))?;
                if !a.is_finite() || !(0.0..=8.0).contains(&a) {
                    return Err(format!("{key} ({a}) must be finite and in [0.0, 8.0]"));
                }
                Ok(Some(a))
            }
            None => Ok(None),
        }
    };
    let alpha_default_kv = parse_alpha("glp.alpha_default")?;
    let alpha_kv = parse_alpha("glp.alpha")?;
    if let (Some(a), Some(b)) = (alpha_default_kv, alpha_kv) {
        if (a - b).abs() > 1e-6 {
            return Err(format!(
                "Conflicting glp.alpha_default ({a}) and glp.alpha ({b})"
            ));
        }
    }
    let alpha_default = alpha_default_kv.or(alpha_kv);

    // glp.rank if present == 1
    let rank = match kv_map.get("glp.rank") {
        Some(v) => {
            let r = v
                .as_u32()
                .ok_or_else(|| "Invalid glp.rank value".to_string())?;
            if r != 1 {
                return Err(format!("Unsupported glp.rank {r} (expected 1)"));
            }
            Some(r)
        }
        None => None,
    };

    // glp.hidden_size if present
    let kv_hidden_size = match kv_map.get("glp.hidden_size") {
        Some(v) => {
            let h = v
                .as_usize()
                .ok_or_else(|| "Invalid glp.hidden_size value".to_string())?;
            if h == 0 {
                return Err("glp.hidden_size must be >= 1".into());
            }
            Some(h)
        }
        None => None,
    };

    let get_opt_str = |key: &str| -> Option<String> {
        kv_map
            .get(key)
            .and_then(GgufValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let hook_point = get_opt_str("glp.hook_point");
    let base_model = get_opt_str("glp.base_model").or_else(|| {
        let org = get_opt_str("general.base_model.0.organization");
        let name = get_opt_str("general.base_model.0.name");
        match (org, name) {
            (Some(o), Some(n)) => Some(format!("{o}/{n}")),
            (None, Some(n)) => Some(n),
            _ => None,
        }
    });
    let base_revision =
        get_opt_str("glp.base_revision").or_else(|| get_opt_str("general.base_model.0.version"));
    let author = get_opt_str("glp.author").or_else(|| get_opt_str("general.author"));
    let license = get_opt_str("glp.license").or_else(|| get_opt_str("general.license"));
    let name = get_opt_str("glp.name").or_else(|| get_opt_str("general.name"));
    let description =
        get_opt_str("glp.description").or_else(|| get_opt_str("general.description"));

    let declared_content_sha256 = match kv_map.get("glp.content_sha256") {
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "glp.content_sha256 must be a string".to_string())?
                .trim()
                .to_ascii_lowercase();
            if !is_hex_lower_len(&s, 64) {
                return Err(format!(
                    "Invalid glp.content_sha256 \"{s}\" (expected 64 hex chars)"
                ));
            }
            Some(s)
        }
        None => None,
    };

    // Parse tensor info entries
    struct RawGgufTensor {
        name: String,
        layer_idx: u32,
        shape: Vec<usize>,
        offset: usize,
        byte_length: usize,
    }

    let mut raw_tensors: Vec<RawGgufTensor> = Vec::with_capacity(tensor_count as usize);
    let mut seen_layers: HashSet<u32> = HashSet::new();
    let mut common_hidden: Option<usize> = None;

    for _ in 0..tensor_count {
        let tname = cur.read_string()?;
        let n_dims = cur.read_u32()?;
        if n_dims == 0 || n_dims > 4 {
            return Err(format!(
                "Invalid GGUF tensor rank {n_dims} for \"{tname}\""
            ));
        }
        let mut dims = Vec::with_capacity(n_dims as usize);
        for _ in 0..n_dims {
            let d = usize::try_from(cur.read_u64()?)
                .map_err(|_| format!("GGUF dimension overflow for \"{tname}\""))?;
            dims.push(d);
        }
        let ggml_type = cur.read_u32()?;
        let offset_u64 = cur.read_u64()?;
        let offset = usize::try_from(offset_u64)
            .map_err(|_| format!("GGUF tensor offset overflow for \"{tname}\""))?;

        let Some(layer_idx) = parse_glp_tensor_layer(&tname) else {
            return Err(format!(
                "Unrecognized GLP tensor name \"{tname}\" (expected direction.<L>, glp.layer.<L>.direction, glp.layers.<L>.direction, blk.<L>.glp.direction, or layer.<L>.direction)"
            ));
        };
        if !seen_layers.insert(layer_idx) {
            return Err(format!("Duplicate GLP layer index {layer_idx} (\"{tname}\")"));
        }
        if ggml_type != 0 {
            return Err(format!(
                "Unsupported GGUF tensor dtype {ggml_type} for \"{tname}\" (expected 0 / F32)"
            ));
        }

        let hidden_size = match dims.as_slice() {
            [h] if *h >= 1 => *h,
            [h, 1] if *h >= 1 => *h,
            [1, h] if *h >= 1 => *h,
            _ => {
                return Err(format!(
                    "Invalid GLP tensor shape {dims:?} for \"{tname}\" (expected [H], [H, 1], or [1, H] with H >= 1)"
                ));
            }
        };
        match common_hidden {
            None => common_hidden = Some(hidden_size),
            Some(expected_h) if expected_h != hidden_size => {
                return Err(format!(
                    "Inconsistent GLP hidden_size for \"{tname}\": got {hidden_size}, expected {expected_h}"
                ));
            }
            Some(_) => {}
        }

        let byte_length = hidden_size
            .checked_mul(4)
            .ok_or_else(|| format!("GLP tensor byte length overflow for \"{tname}\""))?;

        raw_tensors.push(RawGgufTensor {
            name: tname,
            layer_idx,
            shape: dims,
            offset,
            byte_length,
        });
    }

    let hidden_size = common_hidden.ok_or_else(|| "GGUF file contains no tensors".to_string())?;
    if let Some(expected_h) = kv_hidden_size {
        if expected_h != hidden_size {
            return Err(format!(
                "GLP hidden_size mismatch: metadata says {expected_h}, tensors have {hidden_size}"
            ));
        }
    }

    // Align data section start
    let rem = cur.pos % alignment;
    let data_start = if rem == 0 {
        cur.pos
    } else {
        cur.pos
            .checked_add(alignment - rem)
            .ok_or_else(|| "GGUF data alignment overflow".to_string())?
    };
    if data_start > raw.len() {
        return Err("GGUF tensor data alignment exceeds buffer length".into());
    }
    let data_byte_length = raw.len() - data_start;

    // Validate in-bounds and non-overlapping spans
    let mut spans: Vec<(usize, usize, &str)> = Vec::with_capacity(raw_tensors.len());
    for t in &raw_tensors {
        let end = t
            .offset
            .checked_add(t.byte_length)
            .ok_or_else(|| format!("GGUF tensor span overflow for \"{}\"", t.name))?;
        if end > data_byte_length {
            return Err(format!(
                "GGUF tensor \"{}\" span [{}, {}) exceeds data section ({data_byte_length} bytes)",
                t.name, t.offset, end
            ));
        }
        spans.push((t.offset, end, t.name.as_str()));
    }
    spans.sort_by_key(|s| s.0);
    for win in spans.windows(2) {
        if win[1].0 < win[0].1 {
            return Err(format!(
                "Overlapping GGUF tensor spans between \"{}\" and \"{}\"",
                win[0].2, win[1].2
            ));
        }
    }

    // Validate every F32 value is finite and each vector has unit L2 norm (|norm - 1.0| <= 1e-3)
    for t in &raw_tensors {
        let abs_start = data_start + t.offset;
        let abs_end = abs_start + t.byte_length;
        let bytes = &raw[abs_start..abs_end];
        let mut sum_sq: f64 = 0.0;
        for chunk in bytes.chunks_exact(4) {
            let val = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            if !val.is_finite() {
                return Err(format!(
                    "Non-finite F32 value in GLP tensor \"{}\"",
                    t.name
                ));
            }
            let vf = val as f64;
            sum_sq += vf * vf;
        }
        let norm = sum_sq.sqrt();
        if (norm - 1.0).abs() > 1e-3 {
            return Err(format!(
                "GLP tensor \"{}\" L2 norm {norm:.6} is not unit length (expected 1.0 +/- 1e-3)",
                t.name
            ));
        }
    }

    // Sort indices by ascending layer index
    let mut sorted_order: Vec<usize> = (0..raw_tensors.len()).collect();
    sorted_order.sort_by_key(|&i| raw_tensors[i].layer_idx);
    let layer_indices: Vec<u32> = sorted_order
        .iter()
        .map(|&i| raw_tensors[i].layer_idx)
        .collect();

    // Verify glp.layer_ids_zero_based exact set match if present
    if let Some(layer_ids_kv) = kv_map.get("glp.layer_ids_zero_based") {
        let mut declared_ids: Vec<u32> = match layer_ids_kv {
            GgufValue::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err("glp.layer_ids_zero_based cannot be empty".into());
                }
                let mut out = Vec::new();
                for tok in trimmed.split(',') {
                    let id = parse_strict_u32(tok.trim()).ok_or_else(|| {
                        format!("Invalid layer ID \"{}\" in glp.layer_ids_zero_based", tok.trim())
                    })?;
                    out.push(id);
                }
                out
            }
            GgufValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let id = item.as_u32().ok_or_else(|| {
                        "Invalid integer element in glp.layer_ids_zero_based array".to_string()
                    })?;
                    out.push(id);
                }
                out
            }
            _ => {
                return Err("glp.layer_ids_zero_based must be a string or integer array".into());
            }
        };
        let unique_count: HashSet<u32> = declared_ids.iter().copied().collect();
        if unique_count.len() != declared_ids.len() {
            return Err("glp.layer_ids_zero_based contains duplicate layer IDs".into());
        }
        declared_ids.sort_unstable();
        if declared_ids != layer_indices {
            return Err(format!(
                "glp.layer_ids_zero_based ({declared_ids:?}) does not match tensor layers ({layer_indices:?})"
            ));
        }
    }

    // Compute canonical SHA-256 over raw F32 tensor bytes in ascending layer index order
    let mut hasher = Sha256::new();
    for &idx in &sorted_order {
        let t = &raw_tensors[idx];
        let abs_start = data_start + t.offset;
        let abs_end = abs_start + t.byte_length;
        hasher.update(&raw[abs_start..abs_end]);
    }
    let computed_content_sha256 = hex::encode(hasher.finalize());

    if let Some(ref expected) = declared_content_sha256 {
        if *expected != computed_content_sha256 {
            return Err(format!(
                "GLP content_sha256 mismatch: expected {expected}, got {computed_content_sha256}"
            ));
        }
    }

    let layer_range = format_glp_layer_range(&layer_indices);
    let layers: Vec<String> = layer_indices.iter().map(|l| format!("L{l}")).collect();

    let tensors: Vec<SafetensorsTensorInfo> = raw_tensors
        .into_iter()
        .map(|t| SafetensorsTensorInfo {
            name: t.name,
            dtype: "F32".to_string(),
            shape: t.shape,
            data_offsets: [t.offset, t.offset + t.byte_length],
            byte_length: t.byte_length,
        })
        .collect();

    let glp = ParsedGlpMetadata {
        spec_version,
        mode,
        hook_point,
        alpha_default,
        rank,
        hidden_size,
        base_model,
        base_revision,
        author,
        license,
        name,
        description,
        layer_indices,
        layer_range,
        content_sha256: declared_content_sha256,
        computed_content_sha256,
    };

    Ok(ParsedSafetensorsHeader {
        header_byte_length: data_start,
        data_byte_length,
        total_byte_length: raw.len(),
        metadata,
        tensors,
        layers,
        format: WeightPatchFormat::GlpGguf,
        rank1_layers: Vec::new(),
        container: "gguf".to_string(),
        glp: Some(glp),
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

/// Decode a raw (safetensors or Weightless GLP GGUF v3) or zlib-compressed patch
/// payload and inspect its header, SHA-256 digests, and QR eligibility.
pub fn inspect_weight_patch_bytes(input_bytes: &[u8]) -> Result<InspectedWeightPatch, String> {
    let (safetensors_bytes, zlib_bytes, header) = if is_zlib_header(input_bytes) {
        if input_bytes.len() > MAX_GLP_PATCH_ZLIB_BYTES {
            return Err(format!(
                "Compressed patch exceeds max {MAX_GLP_PATCH_ZLIB_BYTES} bytes"
            ));
        }
        let raw = zlib_decompress(input_bytes, MAX_GLP_PATCH_RAW_BYTES)?;
        if is_gguf_header(&raw) {
            let header = parse_glp_gguf_header(&raw)?;
            (raw, input_bytes.to_vec(), header)
        } else {
            if input_bytes.len() > MAX_PATCH_ZLIB_BYTES {
                return Err(format!(
                    "Compressed patch exceeds max {MAX_PATCH_ZLIB_BYTES} bytes"
                ));
            }
            if raw.len() > MAX_PATCH_RAW_BYTES {
                return Err(format!(
                    "Payload exceeds max size ({MAX_PATCH_RAW_BYTES} bytes)"
                ));
            }
            let header = parse_safetensors_header(&raw)?;
            (raw, input_bytes.to_vec(), header)
        }
    } else if is_gguf_header(input_bytes) {
        if input_bytes.len() > MAX_GLP_PATCH_RAW_BYTES {
            return Err(format!(
                "GLP GGUF patch exceeds max {MAX_GLP_PATCH_RAW_BYTES} bytes"
            ));
        }
        let header = parse_glp_gguf_header(input_bytes)?;
        let compressed = zlib_compress(input_bytes)?;
        if compressed.len() > MAX_GLP_PATCH_ZLIB_BYTES {
            return Err(format!(
                "Compressed GLP GGUF patch ({} B) exceeds max {MAX_GLP_PATCH_ZLIB_BYTES} bytes",
                compressed.len()
            ));
        }
        (input_bytes.to_vec(), compressed, header)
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
        let header = parse_safetensors_header(input_bytes)?;
        (input_bytes.to_vec(), compressed, header)
    };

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
    let encoding = if inspected.header.glp.is_some() {
        GLP_GGUF_ENCODING
    } else {
        PATCH_ENCODING
    };

    let mut tags: Vec<Vec<String>> = vec![
        vec!["title".into(), title.to_string()],
        vec!["base".into(), base_model_id.to_string()],
        vec!["format".into(), inspected.header.format.as_str().to_string()],
        vec!["encoding".into(), encoding.to_string()],
        vec!["sha256".into(), inspected.sha256.clone()],
        vec!["zsha256".into(), inspected.zlib_sha256.clone()],
        vec![
            "size".into(),
            inspected.safetensors_bytes.len().to_string(),
        ],
        vec!["zsize".into(), inspected.zlib_bytes.len().to_string()],
    ];

    if let Some(ref glp) = inspected.header.glp {
        tags.push(vec!["glp_version".into(), glp.spec_version.to_string()]);
        if let Some(ref hook) = glp.hook_point {
            tags.push(vec!["glp_hook".into(), hook.clone()]);
        }
        if let Some(alpha) = glp.alpha_default {
            tags.push(vec!["glp_alpha".into(), alpha.to_string()]);
        }
        tags.push(vec!["glp_hidden".into(), glp.hidden_size.to_string()]);
        if !glp.layer_range.is_empty() {
            tags.push(vec!["glp_layers".into(), glp.layer_range.clone()]);
        }
        tags.push(vec![
            "glp_content_sha256".into(),
            glp.computed_content_sha256.clone(),
        ]);
    }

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
    if inspected.header.glp.is_some() {
        push_t("weightless".into());
        push_t("steering".into());
    }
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
    let (max_zlib_bytes, max_raw_bytes) = if encoding == PATCH_ENCODING {
        (MAX_PATCH_ZLIB_BYTES, MAX_PATCH_RAW_BYTES)
    } else if encoding == GLP_GGUF_ENCODING {
        (MAX_GLP_PATCH_ZLIB_BYTES, MAX_GLP_PATCH_RAW_BYTES)
    } else {
        return None;
    };
    if !is_hex_lower_len(&sha, 64) {
        return None;
    }

    let zlib_bytes = base64_to_bytes(&event.content).ok()?;
    if zlib_bytes.is_empty() || zlib_bytes.len() > max_zlib_bytes {
        return None;
    }
    if !is_zlib_header(&zlib_bytes) {
        return None;
    }

    let raw_size = tag_val("size")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0 && n <= max_raw_bytes)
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

    let default_format = if encoding == GLP_GGUF_ENCODING {
        "glp-gguf"
    } else {
        "safetensors"
    };
    let format = WeightPatchFormat::from_str_lossy(tag_val("format").unwrap_or(default_format));

    let glp_version = tag_val("glp_version")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| (1..=3).contains(&v));
    let glp_hook = tag_val("glp_hook")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let glp_alpha = tag_val("glp_alpha")
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|a| a.is_finite() && (0.0..=8.0).contains(a));
    let glp_hidden = tag_val("glp_hidden")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    let glp_layers = tag_val("glp_layers")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let glp_content_sha256 = tag_val("glp_content_sha256")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_lower_len(s, 64));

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
        glp_version,
        glp_hook,
        glp_alpha,
        glp_hidden,
        glp_layers,
        glp_content_sha256,
    })
}

/// Full verification of a parsed kind-2006 event: checks optional compressed
/// SHA-256, decompresses zlib (bounded by `MAX_PATCH_RAW_BYTES` for safetensors
/// or `MAX_GLP_PATCH_RAW_BYTES` for GLP GGUF), verifies raw SHA-256 against the
/// signed tag, and parses/validates the container header.
pub fn decode_and_verify_weight_patch(
    parsed: &ParsedWeightPatchEvent,
) -> Result<VerifiedWeightPatch, String> {
    let is_glp = if parsed.encoding == GLP_GGUF_ENCODING {
        true
    } else if parsed.encoding == PATCH_ENCODING {
        false
    } else {
        return Err(format!("Unsupported patch encoding \"{}\"", parsed.encoding));
    };
    let max_raw_bytes = if is_glp {
        MAX_GLP_PATCH_RAW_BYTES
    } else {
        MAX_PATCH_RAW_BYTES
    };
    let zlib_bytes = base64_to_bytes(&parsed.payload_base64)?;
    if let Some(expected_z) = &parsed.zlib_sha256 {
        let z_digest = sha256_hex(&zlib_bytes);
        if z_digest != *expected_z {
            return Err(format!(
                "Compressed patch SHA-256 mismatch: expected {expected_z}, got {z_digest}"
            ));
        }
    }
    let safetensors_bytes = zlib_decompress(&zlib_bytes, max_raw_bytes)?;
    let raw_digest = sha256_hex(&safetensors_bytes);
    if raw_digest != parsed.sha256 {
        let label = if is_glp { "GLP GGUF" } else { "Safetensors" };
        return Err(format!(
            "{label} SHA-256 mismatch: expected {}, got {raw_digest}",
            parsed.sha256
        ));
    }
    let header = if is_glp {
        let h = parse_glp_gguf_header(&safetensors_bytes)?;
        if let (Some(expected_csha), Some(glp)) = (&parsed.glp_content_sha256, &h.glp) {
            if glp.computed_content_sha256 != *expected_csha {
                return Err(format!(
                    "GLP content_sha256 tag mismatch: expected {expected_csha}, got {}",
                    glp.computed_content_sha256
                ));
            }
        }
        h
    } else {
        parse_safetensors_header(&safetensors_bytes)?
    };
    Ok(VerifiedWeightPatch {
        safetensors_bytes,
        zlib_bytes,
        header,
    })
}
