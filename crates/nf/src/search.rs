//! `nf search` / `nf info` — JSON parity of apps/cli/src/search.ts and
//! apps/cli/src/info.ts against the TS reference (camelCase keys).

use std::io::Write;

use serde_json::{json, Value};

use crate::cli::Res;
use crate::relay::{query_model_events, RelayTransport};
use crate::util::write_json_pretty;

/// SearchHit (search.ts:51-68): camelCase keys; files are ModelFile objects.
fn search_hit_json(parsed: &nf_core::nip35::ParsedModelEvent) -> Value {
    let files: Vec<Value> = parsed
        .files
        .iter()
        .map(|f| {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), json!(f.name));
            m.insert("size".into(), json!(f.size));
            if let Some(s) = &f.sha256 {
                m.insert("sha256".into(), json!(s));
            }
            if let Some(p) = &f.pieces_root {
                m.insert("piecesRoot".into(), json!(p));
            }
            Value::Object(m)
        })
        .collect();
    // search.ts:53-69 — SearchHit has NO webSeedEntries key (info.ts spreads the
    // full parsed event, so webSeedEntries stays on the info output only).
    let mut v = json!({
        "title": parsed.title,
        "modelId": parsed.model_id,
        "license": parsed.license,
        "architecture": parsed.architecture,
        "quantization": parsed.quantization,
        "params": parsed.params,
        "type": parsed.model_type.as_str(),
        "revision": parsed.revision,
        "formats": parsed.formats,
        "totalSize": parsed.total_size,
        "infoHash": parsed.info_hash_hex,
        "infoHashV2": parsed.info_hash_v2,
        "files": files,
        "webSeeds": parsed.web_seeds,
        "ipfsCids": parsed.ipfs_cids,
        "pubkey": parsed.event.pubkey,
        "created_at": parsed.event.created_at,
    });
    if let Some(ref oap_id) = parsed.oap_content_id {
        v.as_object_mut()
            .unwrap()
            .insert("oapContentId".into(), json!(oap_id));
    }
    v
}

/// info.ts output (info.ts:46-72): {..., ...latest, magnet, event}
fn info_json(parsed: &nf_core::nip35::ParsedModelEvent) -> Value {
    let mut v = search_hit_json(parsed);
    let obj = v.as_object_mut().unwrap();
    let web_seed_entries: Vec<Value> = parsed
        .web_seed_entries
        .iter()
        .map(|w| json!({"url": w.url, "flat": w.flat}))
        .collect();
    obj.insert("webSeedEntries".into(), json!(web_seed_entries));
    obj.insert("ok".into(), json!(true));
    obj.insert("upstream".into(), json!(parsed.upstream));
    obj.insert("trackers".into(), json!(parsed.trackers));
    obj.insert("categories".into(), json!(parsed.categories));
    obj.insert("description".into(), json!(parsed.description));
    obj.insert("magnet".into(), json!(format_magnet(parsed)));
    obj.insert("event".into(), serde_json::to_value(&parsed.event).unwrap_or(Value::Null));
    v
}

fn format_magnet(parsed: &nf_core::nip35::ParsedModelEvent) -> Option<String> {
    let name = parsed.title.trim();
    if name.is_empty() {
        return None;
    }
    let opts = nf_core::magnet::MagnetOptions {
        info_hash_hex: Some(parsed.info_hash_hex.clone()),
        info_hash_v2_hex: parsed.info_hash_v2.clone(),
        name: Some(name.to_string()),
        trackers: parsed.trackers.clone(),
        web_seeds: parsed.web_seeds.clone(),
        length: Some(parsed.total_size),
    };
    nf_core::magnet::create_magnet(&opts).ok()
}

pub fn run_search(
    query: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .collect();
    let events = query_model_events(transport, relays, json!({}), 30_000)?;
    let mut matches: Vec<Value> = Vec::new();
    for parsed in &events {
        if !tokens.is_empty() {
            let haystack = format!(
                "{} {} {}",
                parsed.title,
                parsed.model_id,
                parsed.oap_content_id.as_deref().unwrap_or("")
            )
            .to_lowercase();
            let all = tokens
                .iter()
                .all(|t| haystack.contains(t.as_str()));
            if !all {
                continue;
            }
        }
        matches.push(search_hit_json(parsed));
    }
    matches.sort_by(|a, b| {
        b["created_at"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["created_at"].as_i64().unwrap_or(0))
    });
    write_json_pretty(
        out,
        &json!({"ok": true, "query": query, "count": matches.len(), "results": matches}),
    );
    Ok(0)
}

pub fn run_info(
    model_id: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let target_lower = model_id.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&target_lower);
    let events = if by_oap {
        let direct = query_model_events(transport, relays, json!({"#i": [&target_lower]}), 30_000)?;
        if !direct.iter().any(|e| e.oap_content_id.as_deref() == Some(target_lower.as_str())) {
            query_model_events(transport, relays, json!({"limit": 1000}), 30_000)?
        } else {
            direct
        }
    } else {
        query_model_events(transport, relays, json!({"#d": [model_id]}), 30_000)?
    };
    let latest = events
        .iter()
        .filter(|e| {
            if by_oap {
                e.oap_content_id
                    .as_deref()
                    .map(|id| id.eq_ignore_ascii_case(&target_lower))
                    .unwrap_or(false)
            } else {
                e.model_id == model_id
            }
        })
        .max_by_key(|e| e.event.created_at);
    let Some(latest) = latest else {
        return Err(format!("no kind-2003 event found for {model_id}").into());
    };
    write_json_pretty(out, &info_json(latest));
    Ok(0)
}

/// parsed_event JSON — kept for torznab/internal consumers (snake_case).
pub fn parsed_event_json(parsed: &nf_core::nip35::ParsedModelEvent) -> Value {
    let tags = &parsed.event.tags;
    let tag = |name: &str| -> Option<String> {
        tags.iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some(name))
            .and_then(|t| t.get(1).cloned())
    };
    let web_seed = tags
        .iter()
        .find(|t| {
            t.first().map(|s| s.as_str()) == Some("webseed")
                && t.get(2).map(|s| s.as_str()) != Some("flat")
        })
        .and_then(|t| t.get(1).cloned());
    let web_seed_flat = tags
        .iter()
        .find(|t| {
            t.first().map(|s| s.as_str()) == Some("webseed")
                && t.get(2).map(|s| s.as_str()) == Some("flat")
        })
        .and_then(|t| t.get(1).cloned());
    let files_json: Vec<Value> = parsed
        .files
        .iter()
        .map(|f| json!({"name": f.name, "size": f.size, "sha256": f.sha256, "pieces_root": f.pieces_root}))
        .collect();
    json!({
        "kind": parsed.event.kind,
        "id": parsed.event.id,
        "pubkey": parsed.event.pubkey,
        "created_at": parsed.event.created_at,
        "model_id": parsed.model_id,
        "name": parsed.title,
        "description": parsed.description,
        "type": parsed.model_type.as_str(),
        "license": parsed.license,
        "revision": parsed.revision,
        "trackers": parsed.trackers,
        "seeders": tag("seeders").and_then(|s| s.parse::<i64>().ok()),
        "leechers": tag("leechers").and_then(|s| s.parse::<i64>().ok()),
        "infohash": parsed.info_hash_hex,
        "infohash_v2": parsed.info_hash_v2,
        "magnet": format_magnet(parsed),
        "files": files_json,
        "web_seed": web_seed,
        "web_seed_flat": web_seed_flat,
        "ipfs_cids": parsed.ipfs_cids,
    })
}