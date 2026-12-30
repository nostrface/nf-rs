//! `nf patch <inspect|list|publish|export|apply>` — Nostr-native safetensors
//! weight patches & QR micro-adapters (kind: 2006).
//!
//! Rust parity of `apps/cli/src/patch.ts`.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use nf_core::patch::{
    create_weight_patch_event, decode_and_verify_weight_patch, dequantize_q4_nibble_vector,
    inspect_weight_patch_bytes, parse_safetensors_header, parse_weight_patch_event,
    ParsedWeightPatchEvent, WeightPatchFormat, WeightPatchInput, MAX_QR_BINARY_BYTES,
    WEIGHT_PATCH_EVENT_KIND,
};

use crate::args::{flag, flag_all, has_flag, ParsedArgs};
use crate::bech32::{decode_secret_key, encode_npub};
use crate::cli::{resolve_relays, Res};
use crate::relay::RelayTransport;
use crate::util::write_json_pretty;

const PATCH_RELAY_TIMEOUT_MS: u64 = 15_000;

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_path(raw: &str) -> Res<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

fn fetch_patch_event_by_id(
    event_id: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
) -> Res<ParsedWeightPatchEvent> {
    if relays.is_empty() {
        return Err(
            "patch: --relays ws://... or NF_RELAYS env is required to fetch an event ID".into(),
        );
    }
    let id_lower = event_id.to_ascii_lowercase();
    let filter = json!({
        "ids": [id_lower],
        "kinds": [WEIGHT_PATCH_EVENT_KIND],
        "limit": 1
    });
    let events = transport.query(relays, PATCH_RELAY_TIMEOUT_MS, &filter)?;
    let ev = events
        .into_iter()
        .find(|e| e.id.eq_ignore_ascii_case(&id_lower) && e.kind == WEIGHT_PATCH_EVENT_KIND)
        .ok_or_else(|| format!("patch: event {event_id} not found on relays"))?;
    parse_weight_patch_event(&ev)
        .ok_or_else(|| format!("patch: event {event_id} failed signature or payload validation").into())
}

pub fn run_patch(
    args: &ParsedArgs,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let sub = args.positional.first().map(|s| s.as_str());
    let relays = resolve_relays(args);
    match sub {
        Some("inspect") => {
            let Some(target) = args.positional.get(1) else {
                return Err(
                    "patch inspect: usage: nf patch inspect <file.safetensors|file.gguf|file.zlib|event-id>"
                        .into(),
                );
            };
            run_patch_inspect(target, &relays, transport, out)
        }
        Some("list") => {
            let limit = match flag(args, "limit") {
                Some(raw) => {
                    let n = raw
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| "patch list: --limit must be a positive integer".to_string())?;
                    if n == 0 {
                        return Err("patch list: --limit must be a positive integer".into());
                    }
                    Some(n)
                }
                None => None,
            };
            run_patch_list(flag(args, "base").as_deref(), limit, &relays, transport, out)
        }
        Some("publish") => {
            let Some(file) = args.positional.get(1) else {
                return Err(
                    "patch publish: usage: nf patch publish <file.safetensors|file.gguf|file.zlib> [--base <org/model>] [--title T] [--summary S] [--relays ...] [--nsec ...]"
                        .into(),
                );
            };
            let base_model_id = flag(args, "base").or_else(|| flag(args, "id"));
            let dry_run = has_flag(args, "dry-run");
            let nsec = if dry_run {
                None
            } else {
                crate::key::resolve_nsec(
                    flag(args, "nsec").as_deref(),
                    flag(args, "nsec-file").as_deref(),
                )
                .map_err(|e| format!("patch publish: {e}"))?
                .map(|k| k.nsec)
            };
            run_patch_publish_with_args(
                PatchPublishOpts {
                    file: file.clone(),
                    base_model_id,
                    title: flag(args, "title"),
                    base_info_hash_hex: flag(args, "infohash").or_else(|| flag(args, "x")),
                    summary: flag(args, "summary").or_else(|| flag(args, "content")),
                    tags: flag_all(args, "tag"),
                    dry_run,
                    relays,
                    nsec,
                },
                Some(args),
                transport,
                out,
            )
        }
        Some("export") => {
            let event_id = args.positional.get(1);
            let out_path = flag(args, "out").or_else(|| flag(args, "o"));
            let (Some(event_id), Some(out_path)) = (event_id, out_path) else {
                return Err(
                    "patch export: usage: nf patch export <event-id> --out <patch.safetensors> [--zlib]"
                        .into(),
                );
            };
            run_patch_export(event_id, &out_path, has_flag(args, "zlib"), &relays, transport, out)
        }
        Some("apply") => {
            let target = args.positional.get(1);
            let model_path = flag(args, "model").or_else(|| flag(args, "dir"));
            let (Some(target), Some(model_path)) = (target, model_path) else {
                return Err(
                    "patch apply: usage: nf patch apply <file|event-id> --model <model.safetensors|dir> [--out patched.safetensors] [--dry-run]"
                        .into(),
                );
            };
            run_patch_apply(
                PatchApplyOpts {
                    target: target.clone(),
                    model_path,
                    out_path: flag(args, "out").or_else(|| flag(args, "o")),
                    dry_run: has_flag(args, "dry-run"),
                    relays,
                },
                transport,
                out,
            )
        }
        _ => Err("patch: usage: nf patch <inspect|list|publish|export|apply> ...".into()),
    }
}

pub fn run_patch_inspect(
    target: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let target = target.trim();
    if is_hex64(target) {
        let parsed = fetch_patch_event_by_id(target, relays, transport)?;
        let verified = decode_and_verify_weight_patch(&parsed)?;
        let npub = encode_npub(&parsed.pubkey)?;
        let mut payload = json!({
            "ok": true,
            "source": "nostr",
            "eventId": parsed.id,
            "pubkey": parsed.pubkey,
            "npub": npub,
            "createdAt": parsed.created_at,
            "title": parsed.title,
            "baseModelId": parsed.base_model_id,
            "baseInfoHashHex": parsed.base_info_hash_hex,
            "summary": parsed.summary,
            "format": verified.header.format,
            "container": verified.header.container,
            "sha256": parsed.sha256,
            "zlibSha256": parsed.zlib_sha256,
            "rawSize": verified.safetensors_bytes.len(),
            "zlibSize": verified.zlib_bytes.len(),
            "qrReady": parsed.qr_ready,
            "qrMaxBytes": MAX_QR_BINARY_BYTES,
            "layers": verified.header.layers,
            "rank1Layers": verified.header.rank1_layers,
            "tensors": verified.header.tensors,
        });
        if let Some(ref glp) = verified.header.glp {
            payload["glp"] = json!(glp);
        }
        write_json_pretty(out, &payload);
        return Ok(0);
    }

    let resolved = resolve_path(target)?;
    let bytes = fs::read(&resolved)?;
    let inspected = inspect_weight_patch_bytes(&bytes)?;
    let mut payload = json!({
        "ok": true,
        "source": "file",
        "file": resolved.to_string_lossy(),
        "format": inspected.header.format,
        "container": inspected.header.container,
        "sha256": inspected.sha256,
        "zlibSha256": inspected.zlib_sha256,
        "rawSize": inspected.safetensors_bytes.len(),
        "zlibSize": inspected.zlib_bytes.len(),
        "qrReady": inspected.qr_ready,
        "qrMaxBytes": MAX_QR_BINARY_BYTES,
        "layers": inspected.header.layers,
        "rank1Layers": inspected.header.rank1_layers,
        "tensors": inspected.header.tensors,
    });
    if let Some(ref glp) = inspected.header.glp {
        payload["glp"] = json!(glp);
    }
    write_json_pretty(out, &payload);
    Ok(0)
}

pub fn run_patch_list(
    base: Option<&str>,
    limit: Option<usize>,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    if relays.is_empty() {
        return Err("patch list: --relays ws://... or NF_RELAYS env is required".into());
    }
    let filter = json!({
        "kinds": [WEIGHT_PATCH_EVENT_KIND],
        "limit": limit.unwrap_or(100),
    });
    let events = transport.query(relays, PATCH_RELAY_TIMEOUT_MS, &filter)?;
    let base_filter = base
        .map(|b| b.trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty());

    let mut patches: Vec<ParsedWeightPatchEvent> = events
        .iter()
        .filter_map(parse_weight_patch_event)
        .filter(|p| {
            match &base_filter {
                Some(bf) => p.base_model_id.to_ascii_lowercase().contains(bf),
                None => true,
            }
        })
        .collect();
    patches.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    patches.truncate(limit.unwrap_or(50));

    let items: Vec<Value> = patches
        .iter()
        .map(|p| {
            let npub = encode_npub(&p.pubkey).unwrap_or_default();
            json!({
                "id": p.id,
                "title": p.title,
                "baseModelId": p.base_model_id,
                "baseInfoHashHex": p.base_info_hash_hex,
                "format": p.format,
                "rawSize": p.raw_size,
                "zlibSize": p.zlib_size,
                "qrReady": p.qr_ready,
                "layers": p.layers,
                "sha256": p.sha256,
                "pubkey": p.pubkey,
                "npub": npub,
                "createdAt": p.created_at,
                "summary": p.summary,
            })
        })
        .collect();

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "count": items.len(),
            "patches": items,
        }),
    );
    Ok(0)
}

pub struct PatchPublishOpts {
    pub file: String,
    pub base_model_id: Option<String>,
    pub title: Option<String>,
    pub base_info_hash_hex: Option<String>,
    pub summary: Option<String>,
    pub tags: Vec<String>,
    pub dry_run: bool,
    pub relays: Vec<String>,
    pub nsec: Option<String>,
}

pub fn run_patch_publish(
    opts: PatchPublishOpts,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    run_patch_publish_with_args(opts, None, transport, out)
}

fn run_patch_publish_with_args(
    opts: PatchPublishOpts,
    args: Option<&ParsedArgs>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let resolved = resolve_path(&opts.file)?;
    let bytes = fs::read(&resolved)?;
    let inspected = inspect_weight_patch_bytes(&bytes)?;
    let base_model_id = opts
        .base_model_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            inspected
                .header
                .glp
                .as_ref()
                .and_then(|g| g.base_model.clone())
        })
        .ok_or_else(|| {
            "patch publish: --base <org/model> is required (not found in GLP metadata)".to_string()
        })?;
    let title = opts
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| inspected.header.glp.as_ref().and_then(|g| g.name.clone()))
        .unwrap_or_else(|| {
            let short_base = base_model_id.rsplit('/').next().unwrap_or(&base_model_id);
            format!("{short_base} {} patch", inspected.header.format.as_str())
        });
    let summary = opts
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            inspected
                .header
                .glp
                .as_ref()
                .and_then(|g| g.description.clone())
        });

    if opts.dry_run {
        let mut payload = json!({
            "ok": true,
            "dryRun": true,
            "title": title,
            "baseModelId": base_model_id,
            "summary": summary,
            "format": inspected.header.format,
            "rawSize": inspected.safetensors_bytes.len(),
            "zlibSize": inspected.zlib_bytes.len(),
            "qrReady": inspected.qr_ready,
            "layers": inspected.header.layers,
            "sha256": inspected.sha256,
        });
        if let Some(ref glp) = inspected.header.glp {
            payload["glp"] = json!(glp);
        }
        write_json_pretty(out, &payload);
        return Ok(0);
    }

    if opts.relays.is_empty() {
        return Err("patch publish: --relays ws://... or NF_RELAYS env is required".into());
    }

    let secret_key = match opts.nsec.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(nsec) => decode_secret_key(nsec)?,
        None => {
            let empty_args = ParsedArgs {
                positional: Vec::new(),
                flags: Vec::new(),
                extra: Vec::new(),
            };
            crate::key::require_signing_key(
                args.unwrap_or(&empty_args),
                "patch publish",
                true,
            )?
            .secret
        }
    };
    let event = create_weight_patch_event(
        &WeightPatchInput {
            title: title.clone(),
            base_model_id: base_model_id.clone(),
            base_info_hash_hex: opts.base_info_hash_hex,
            base_event_id: None,
            summary,
            tags: opts.tags,
            safetensors_bytes: None,
            zlib_bytes: Some(inspected.zlib_bytes.clone()),
            created_at: None,
        },
        &secret_key,
    )?;

    let res = transport.publish(&opts.relays, PATCH_RELAY_TIMEOUT_MS, &event)?;
    let npub = encode_npub(&event.pubkey)?;
    let mut payload = json!({
        "ok": res.accepted,
        "eventId": event.id,
        "pubkey": event.pubkey,
        "npub": npub,
        "title": title,
        "baseModelId": base_model_id,
        "format": inspected.header.format,
        "rawSize": inspected.safetensors_bytes.len(),
        "zlibSize": inspected.zlib_bytes.len(),
        "qrReady": inspected.qr_ready,
        "sha256": inspected.sha256,
        "relaysAccepted": res.accepted_by.len(),
    });
    if let Some(ref glp) = inspected.header.glp {
        payload["glp"] = json!(glp);
    }
    write_json_pretty(out, &payload);
    Ok(if res.accepted { 0 } else { 1 })
}

pub fn run_patch_export(
    event_id: &str,
    out_path: &str,
    zlib: bool,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let parsed = fetch_patch_event_by_id(event_id, relays, transport)?;
    let verified = decode_and_verify_weight_patch(&parsed)?;
    let out_bytes: &[u8] = if zlib {
        &verified.zlib_bytes
    } else {
        &verified.safetensors_bytes
    };
    let resolved = resolve_path(out_path)?;
    fs::write(&resolved, out_bytes)?;
    let is_glp = verified.header.format == WeightPatchFormat::GlpGguf;
    let encoding = if zlib {
        "zlib"
    } else if is_glp {
        "gguf"
    } else {
        "safetensors"
    };
    let mut payload = json!({
        "ok": true,
        "eventId": parsed.id,
        "out": resolved.to_string_lossy(),
        "encoding": encoding,
        "bytes": out_bytes.len(),
        "sha256": parsed.sha256,
    });
    if is_glp {
        let alpha = verified
            .header
            .glp
            .as_ref()
            .and_then(|g| g.alpha_default)
            .or(parsed.glp_alpha)
            .unwrap_or(1.0);
        payload["ds41ServeHint"] = Value::String(format!(
            "--glp {} --glp-alpha {} --glp-dual-model",
            resolved.to_string_lossy(),
            alpha
        ));
    }
    write_json_pretty(out, &payload);
    Ok(0)
}

// ---------------------------------------------------------------------------
// BF16 / F16 / F32 conversion helpers for in-place rank-1 Q4 patch application
// ---------------------------------------------------------------------------

pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits((bits as u32) << 16)
}

/// Round-to-nearest-even F32 -> BF16 conversion.
pub fn f32_to_bf16(val: f32) -> u16 {
    let bits = val.to_bits();
    if val.is_nan() {
        return ((bits >> 16) as u16) | 0x0040;
    }
    let lsb = (bits >> 16) & 1;
    (bits.wrapping_add(0x7fff).wrapping_add(lsb) >> 16) as u16
}

/// IEEE 754 binary16 -> F32 conversion.
pub fn f16_to_f32(h: u16) -> f32 {
    let s = (h & 0x8000) != 0;
    let e = ((h & 0x7c00) >> 10) as i32;
    let f = (h & 0x03ff) as u32;
    let sign = if s { -1.0f32 } else { 1.0f32 };
    if e == 0 {
        return sign * 2.0f32.powi(-14) * (f as f32 / 1024.0);
    }
    if e == 0x1f {
        return if f != 0 {
            f32::NAN
        } else if s {
            f32::NEG_INFINITY
        } else {
            f32::INFINITY
        };
    }
    sign * 2.0f32.powi(e - 15) * (1.0 + (f as f32) / 1024.0)
}

/// IEEE 754 F32 -> binary16 conversion with round-to-nearest-even.
pub fn f32_to_f16(val: f32) -> u16 {
    let x = val.to_bits();
    let sign = ((x >> 16) & 0x8000) as u16;
    let exp_raw = ((x >> 23) & 0xff) as i32;
    let mant = x & 0x007f_ffff;

    if exp_raw == 0xff {
        if mant != 0 {
            let nan_mant = ((mant >> 13) as u16) | 0x0200;
            return sign | 0x7c00 | nan_mant;
        }
        return sign | 0x7c00;
    }

    let exp = exp_raw - 127 + 15;
    if exp >= 31 {
        return sign | 0x7c00;
    }
    if exp <= 0 {
        if exp < -10 {
            return sign;
        }
        let full_mant = mant | 0x0080_0000;
        let shift = (14 - exp) as u32;
        let half = 1u32 << (shift - 1);
        let remainder = full_mant & ((1u32 << shift) - 1);
        let mut frac = full_mant >> shift;
        if remainder > half || (remainder == half && (frac & 1) != 0) {
            frac += 1;
        }
        return sign | (frac as u16);
    }

    let round_bit = 0x0000_1000u32;
    let remainder = mant & 0x0000_1fff;
    let mut frac = mant >> 13;
    let mut out_exp = exp as u32;
    if remainder > round_bit || (remainder == round_bit && (frac & 1) != 0) {
        frac += 1;
        if frac == 0x0400 {
            frac = 0;
            out_exp += 1;
            if out_exp >= 31 {
                return sign | 0x7c00;
            }
        }
    }
    sign | ((out_exp as u16) << 10) | (frac as u16)
}

pub struct PatchApplyOpts {
    pub target: String,
    pub model_path: String,
    pub out_path: Option<String>,
    pub dry_run: bool,
    pub relays: Vec<String>,
}

/// Apply a rank-1 Q4 weight patch (`W_new = W_old + alpha * (u @ v^T)`) to a
/// local `.safetensors` file (or sharded directory with `model.safetensors.index.json`).
/// Supports `F32`, `BF16`, and `F16` target weight matrices.
pub fn run_patch_apply(
    opts: PatchApplyOpts,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let target_trimmed = opts.target.trim();
    let (safetensors_bytes, patch_header) = if is_hex64(target_trimmed) {
        let parsed = fetch_patch_event_by_id(target_trimmed, &opts.relays, transport)?;
        let verified = decode_and_verify_weight_patch(&parsed)?;
        (verified.safetensors_bytes, verified.header)
    } else {
        let resolved = resolve_path(target_trimmed)?;
        let raw = fs::read(&resolved)?;
        let inspected = inspect_weight_patch_bytes(&raw)?;
        (inspected.safetensors_bytes, inspected.header)
    };

    if patch_header.format == WeightPatchFormat::GlpGguf {
        let export_ref = if is_hex64(target_trimmed) {
            target_trimmed
        } else {
            "<id>"
        };
        return Err(format!(
            "patch apply: GLP steering vectors (glp-gguf) require zero weight repacking — export with `nf patch export {export_ref} --out vector.gguf` and pass `--glp vector.gguf --glp-dual-model` to `ds41-serve`"
        )
        .into());
    }

    if patch_header.format != WeightPatchFormat::Rank1Q4 || patch_header.rank1_layers.is_empty() {
        return Err(format!(
            "patch apply: currently supports rank1-q4 patches (got \"{}\"); use 'nf patch export' to save raw safetensors",
            patch_header.format.as_str()
        )
        .into());
    }

    let patch_data_start = 8 + patch_header.header_byte_length;
    let patch_tensor_map: HashMap<&str, &nf_core::patch::SafetensorsTensorInfo> = patch_header
        .tensors
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    let model_resolved = resolve_path(&opts.model_path)?;
    let st = fs::metadata(&model_resolved)?;

    let mut index_weight_map: Option<HashMap<String, String>> = None;
    if st.is_dir() {
        let idx_path = model_resolved.join("model.safetensors.index.json");
        if let Ok(idx_text) = fs::read_to_string(&idx_path) {
            if let Ok(idx_val) = serde_json::from_str::<Value>(&idx_text) {
                if let Some(wm) = idx_val.get("weight_map").and_then(|v| v.as_object()) {
                    let mut map = HashMap::new();
                    for (k, v) in wm {
                        if let Some(s) = v.as_str() {
                            map.insert(k.clone(), s.to_string());
                        }
                    }
                    index_weight_map = Some(map);
                }
            }
        }
    }

    let explicit_out = match opts.out_path.as_deref() {
        Some(p) => Some(resolve_path(p)?),
        None => None,
    };

    // Keep open shard buffers in memory keyed by source shard path so multiple
    // layers within the same shard accumulate cleanly and `.bak` preserves the
    // untouched original file.
    let mut shard_buffers: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    let mut dirty_order: Vec<PathBuf> = Vec::new();
    let mut applied: Vec<Value> = Vec::new();

    for r1 in &patch_header.rank1_layers {
        let u_key = format!("{}::u_q4", r1.layer);
        let v_key = format!("{}::v_q4", r1.layer);
        let u_info = patch_tensor_map
            .get(u_key.as_str())
            .ok_or_else(|| format!("patch apply: missing tensor \"{u_key}\""))?;
        let v_info = patch_tensor_map
            .get(v_key.as_str())
            .ok_or_else(|| format!("patch apply: missing tensor \"{v_key}\""))?;
        let [u_scale, v_scale, alpha] = r1.scales.unwrap_or([1.0, 1.0, 1.0]);

        let u_vec = dequantize_q4_nibble_vector(
            &safetensors_bytes[patch_data_start + u_info.data_offsets[0]
                ..patch_data_start + u_info.data_offsets[1]],
            u_scale,
        );
        let v_vec = dequantize_q4_nibble_vector(
            &safetensors_bytes[patch_data_start + v_info.data_offsets[0]
                ..patch_data_start + v_info.data_offsets[1]],
            v_scale,
        );

        let candidate_names = [
            r1.layer.clone(),
            format!("{}.weight", r1.layer),
            format!("model.{}", r1.layer),
            format!("model.{}.weight", r1.layer),
        ];

        let shard_path = if st.is_file() {
            model_resolved.clone()
        } else if let Some(ref wm) = index_weight_map {
            let matched = candidate_names
                .iter()
                .find(|n| wm.contains_key(n.as_str()))
                .ok_or_else(|| {
                    format!(
                        "patch apply: layer \"{}\" not found in model.safetensors.index.json",
                        r1.layer
                    )
                })?;
            let rel_shard = &wm[matched];
            crate::download::safe_join(&model_resolved, rel_shard).ok_or_else(|| {
                format!(
                    "patch apply: unsafe shard path \"{}\" in model.safetensors.index.json escapes model directory",
                    rel_shard
                )
            })?
        } else {
            model_resolved.join("model.safetensors")
        };

        if !shard_buffers.contains_key(&shard_path) {
            let bytes = fs::read(&shard_path)?;
            shard_buffers.insert(shard_path.clone(), bytes);
            dirty_order.push(shard_path.clone());
        }
        let shard_buf = shard_buffers.get_mut(&shard_path).unwrap();
        let shard_header = parse_safetensors_header(shard_buf)?;
        let target_tensor = shard_header
            .tensors
            .iter()
            .find(|t| candidate_names.iter().any(|c| c == &t.name))
            .ok_or_else(|| {
                format!(
                    "patch apply: tensor for layer \"{}\" not found in {}",
                    r1.layer,
                    shard_path.display()
                )
            })?
            .clone();

        if target_tensor.shape.len() != 2
            || target_tensor.shape[0] != u_vec.len()
            || target_tensor.shape[1] != v_vec.len()
        {
            let shape_str = target_tensor
                .shape
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(",");
            return Err(format!(
                "patch apply: shape mismatch for \"{}\" (model [{}], patch [{},{}])",
                target_tensor.name,
                shape_str,
                u_vec.len(),
                v_vec.len()
            )
            .into());
        }

        let elem_bytes: usize = match target_tensor.dtype.as_str() {
            "F32" => 4,
            "BF16" | "F16" => 2,
            other => {
                return Err(format!(
                    "patch apply: unsupported target tensor dtype \"{other}\" (need F32, BF16, or F16)"
                )
                .into());
            }
        };

        let rows = u_vec.len();
        let cols = v_vec.len();
        let needed_bytes = rows
            .checked_mul(cols)
            .and_then(|n| n.checked_mul(elem_bytes))
            .ok_or_else(|| "patch apply: tensor size overflow".to_string())?;
        let shard_data_start = 8 + shard_header.header_byte_length + target_tensor.data_offsets[0];
        if target_tensor.byte_length < needed_bytes
            || shard_data_start + needed_bytes > shard_buf.len()
        {
            return Err(format!(
                "patch apply: truncated tensor buffer for \"{}\"",
                target_tensor.name
            )
            .into());
        }

        if !opts.dry_run {
            match target_tensor.dtype.as_str() {
                "F32" => {
                    for (r, &u_val) in u_vec.iter().enumerate() {
                        let ua = u_val * alpha;
                        let row_off = shard_data_start + r * cols * 4;
                        for (c, &v_val) in v_vec.iter().enumerate() {
                            let off = row_off + c * 4;
                            let cur = f32::from_le_bytes([
                                shard_buf[off],
                                shard_buf[off + 1],
                                shard_buf[off + 2],
                                shard_buf[off + 3],
                            ]);
                            let updated = cur + ua * v_val;
                            shard_buf[off..off + 4].copy_from_slice(&updated.to_le_bytes());
                        }
                    }
                }
                "BF16" => {
                    for (r, &u_val) in u_vec.iter().enumerate() {
                        let ua = u_val * alpha;
                        let row_off = shard_data_start + r * cols * 2;
                        for (c, &v_val) in v_vec.iter().enumerate() {
                            let off = row_off + c * 2;
                            let cur =
                                bf16_to_f32(u16::from_le_bytes([shard_buf[off], shard_buf[off + 1]]));
                            let updated = f32_to_bf16(cur + ua * v_val);
                            shard_buf[off..off + 2].copy_from_slice(&updated.to_le_bytes());
                        }
                    }
                }
                "F16" => {
                    for (r, &u_val) in u_vec.iter().enumerate() {
                        let ua = u_val * alpha;
                        let row_off = shard_data_start + r * cols * 2;
                        for (c, &v_val) in v_vec.iter().enumerate() {
                            let off = row_off + c * 2;
                            let cur =
                                f16_to_f32(u16::from_le_bytes([shard_buf[off], shard_buf[off + 1]]));
                            let updated = f32_to_f16(cur + ua * v_val);
                            shard_buf[off..off + 2].copy_from_slice(&updated.to_le_bytes());
                        }
                    }
                }
                _ => unreachable!(),
            }
        }

        let reported_shard = explicit_out.as_ref().unwrap_or(&shard_path);
        applied.push(json!({
            "layer": r1.layer,
            "tensor": target_tensor.name,
            "shard": reported_shard.to_string_lossy(),
            "dtype": target_tensor.dtype,
            "shape": target_tensor.shape,
        }));
    }

    if !opts.dry_run {
        for shard_path in &dirty_order {
            let buf = &shard_buffers[shard_path];
            let dest_path = explicit_out.as_ref().unwrap_or(shard_path);
            if let Some(parent) = dest_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            if dest_path == shard_path {
                let mut bak_os = shard_path.as_os_str().to_os_string();
                bak_os.push(".bak");
                let bak_path = PathBuf::from(bak_os);
                fs::copy(shard_path, &bak_path)?;
            }
            // Write via a sibling temp file + atomic_rename_retry instead of
            // truncating `.safetensors` in-place (prevents corruption or Windows
            // mapped-file / Defender sharing-violation truncation failures).
            let mut tmp_os = dest_path.as_os_str().to_os_string();
            tmp_os.push(format!(".tmp.{}", std::process::id()));
            let tmp_path = PathBuf::from(tmp_os);
            if let Err(e) = fs::write(&tmp_path, buf)
                .and_then(|_| crate::util::atomic_rename_retry(&tmp_path, dest_path))
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        }
    }

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "dryRun": opts.dry_run,
            "applied": applied,
        }),
    );
    Ok(0)
}
