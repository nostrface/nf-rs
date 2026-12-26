//! `nf search` / `nf info` — JSON parity of apps/cli/src/search.ts and
//! apps/cli/src/info.ts against the TS reference (camelCase keys), with
//! seamless Hugging Face Hub upstream fallback (`--hf` / `--no-upstream`).

use std::collections::HashSet;
use std::io::Write;

use serde_json::{json, Value};

use crate::args::{flag, has_flag, ParsedArgs};
use crate::cli::Res;
use crate::hf_fallback::{
    can_use_upstream, fetch_hf_upstream_repo, normalize_hf_target, search_hf_upstream_repos,
};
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
    if let Some(ref bm) = parsed.base_model {
        v.as_object_mut()
            .unwrap()
            .insert("baseModel".into(), json!(bm));
    }
    v
}

fn hf_import_to_search_hit(imp: &nf_core::hf::HfImport) -> Value {
    let files: Vec<Value> = imp
        .files
        .iter()
        .map(|f| {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), json!(f.name));
            m.insert("size".into(), json!(f.size.unwrap_or(0)));
            if let Some(s) = &f.sha256 {
                m.insert("sha256".into(), json!(s));
            }
            if let Some(g) = &f.git_oid {
                m.insert("gitOid".into(), json!(g));
            }
            Value::Object(m)
        })
        .collect();
    let web_seeds = imp
        .web_seed
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.clone()])
        .unwrap_or_default();
    json!({
        "archived": false,
        "source": imp.source,
        "upstream": imp.upstream,
        "title": imp.title,
        "modelId": imp.model_id,
        "license": imp.license,
        "architecture": imp.architecture,
        "quantization": Value::Null,
        "params": imp.params,
        "type": imp.repo_type.as_str(),
        "revision": imp.revision,
        "formats": imp.formats,
        "totalSize": imp.total_size,
        "infoHash": "",
        "infoHashV2": Value::Null,
        "files": files,
        "webSeeds": web_seeds,
        "ipfsCids": [],
        "pubkey": "",
        "created_at": 0,
    })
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
    obj.insert(
        "event".into(),
        serde_json::to_value(&parsed.event).unwrap_or(Value::Null),
    );
    v
}

fn hf_info_json(imp: &nf_core::hf::HfImport) -> Value {
    let mut v = hf_import_to_search_hit(imp);
    let obj = v.as_object_mut().unwrap();
    let web_seed_entries: Vec<Value> = imp
        .web_seed
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|u| vec![json!({"url": u, "flat": true})])
        .unwrap_or_default();
    obj.insert("webSeedEntries".into(), json!(web_seed_entries));
    obj.insert("ok".into(), json!(true));
    obj.insert("trackers".into(), json!([]));
    obj.insert("categories".into(), json!(imp.tags));
    obj.insert("description".into(), json!(""));
    obj.insert("magnet".into(), json!(""));
    obj.insert("event".into(), Value::Null);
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
    run_search_with_args(query, None, relays, transport, out)
}

pub fn run_search_with_args(
    raw_query: &str,
    args: Option<&ParsedArgs>,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let (clean_id, repo_type, _) = normalize_hf_target(raw_query, args);
    let token_query = if raw_query.starts_with("http://")
        || raw_query.starts_with("https://")
        || raw_query.starts_with("datasets/")
        || raw_query.starts_with("models/")
    {
        clean_id.as_str()
    } else {
        raw_query
    };

    let explicit_limit = args
        .and_then(|a| flag(a, "limit"))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0);
    let limit = explicit_limit.unwrap_or(20);

    let (events, relay_err) = match query_model_events(transport, relays, json!({}), 30_000) {
        Ok(evs) => (evs, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    if let Some(ref e) = relay_err {
        if !can_use_upstream(args, Some(transport)) {
            return Err(e.clone().into());
        }
    }

    let tokens: Vec<String> = token_query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .collect();
    let mut matches: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    for parsed in &events {
        if !tokens.is_empty() {
            let haystack = format!(
                "{} {} {}",
                parsed.title,
                parsed.model_id,
                parsed.oap_content_id.as_deref().unwrap_or("")
            )
            .to_lowercase();
            let all = tokens.iter().all(|t| haystack.contains(t.as_str()));
            if !all {
                continue;
            }
        }
        seen_ids.insert(parsed.model_id.to_ascii_lowercase());
        matches.push(search_hit_json(parsed));
    }
    matches.sort_by(|a, b| {
        b["created_at"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["created_at"].as_i64().unwrap_or(0))
    });

    let include_hf_flag = args.map(|a| has_flag(a, "hf")).unwrap_or(false);
    let is_exact_repo_query = clean_id.contains('/') && nf_core::hf::is_hf_repo_id(&clean_id);
    let want_hf_search = can_use_upstream(args, Some(transport))
        && (matches.is_empty()
            || include_hf_flag
            || (is_exact_repo_query && !seen_ids.contains(&clean_id.to_ascii_lowercase())));

    if want_hf_search {
        let mut hf_added = 0usize;
        if is_exact_repo_query && !seen_ids.contains(&clean_id.to_ascii_lowercase()) {
            if let Ok(imp) = fetch_hf_upstream_repo(raw_query, None, true, args) {
                seen_ids.insert(imp.model_id.to_ascii_lowercase());
                matches.push(hf_import_to_search_hit(&imp));
                hf_added += 1;
            }
        }
        if matches.len().saturating_sub(hf_added) == 0 || include_hf_flag {
            match search_hf_upstream_repos(token_query, repo_type, limit, args) {
                Ok(hits) => {
                    for imp in hits {
                        if seen_ids.insert(imp.model_id.to_ascii_lowercase()) {
                            matches.push(hf_import_to_search_hit(&imp));
                        }
                    }
                }
                Err(_) if relay_err.is_some() && matches.is_empty() => {
                    return Err(relay_err.unwrap().into());
                }
                Err(_) => {}
            }
        } else if let Some(e) = relay_err {
            if matches.is_empty() {
                return Err(e.into());
            }
        }
    } else if let Some(e) = relay_err {
        return Err(e.into());
    }

    if let Some(lim) = explicit_limit {
        if matches.len() > lim {
            matches.truncate(lim);
        }
    }

    write_json_pretty(
        out,
        &json!({"ok": true, "query": raw_query, "count": matches.len(), "results": matches}),
    );
    Ok(0)
}

pub fn run_info(
    model_id: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    run_info_with_args(model_id, None, relays, transport, out)
}

pub fn run_info_with_args(
    raw_target: &str,
    args: Option<&ParsedArgs>,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let raw_lower = raw_target.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&raw_lower);
    let model_id = if by_oap {
        raw_target.to_string()
    } else {
        let (clean, _, _) = normalize_hf_target(raw_target, args);
        if clean.is_empty() {
            raw_target.to_string()
        } else {
            clean
        }
    };
    let target_lower = model_id.trim().to_ascii_lowercase();
    let rev = args.and_then(|a| flag(a, "revision").or_else(|| flag(a, "rev")));

    let events_res = if by_oap {
        match query_model_events(transport, relays, json!({"#i": [&target_lower]}), 30_000) {
            Ok(direct) => {
                if !direct
                    .iter()
                    .any(|e| e.oap_content_id.as_deref() == Some(target_lower.as_str()))
                {
                    query_model_events(transport, relays, json!({"limit": 1000}), 30_000)
                } else {
                    Ok(direct)
                }
            }
            Err(e) => Err(e),
        }
    } else {
        query_model_events(transport, relays, json!({"#d": [&model_id]}), 30_000)
    };

    let (events, relay_err) = match events_res {
        Ok(evs) => (evs, None),
        Err(e) => (Vec::new(), Some(e)),
    };

    let latest = events
        .iter()
        .filter(|e| {
            let id_ok = if by_oap {
                e.oap_content_id
                    .as_deref()
                    .map(|id| id.eq_ignore_ascii_case(&target_lower))
                    .unwrap_or(false)
            } else {
                e.model_id == model_id
            };
            if !id_ok {
                return false;
            }
            if let Some(ref want_rev) = rev {
                let got = e.revision.as_deref().unwrap_or("");
                if !got.eq_ignore_ascii_case(want_rev)
                    && !got.to_ascii_lowercase().starts_with(&want_rev.to_ascii_lowercase())
                {
                    return false;
                }
            }
            true
        })
        .max_by_key(|e| e.event.created_at);

    if let Some(latest) = latest {
        write_json_pretty(out, &info_json(latest));
        return Ok(0);
    }

    if !by_oap && can_use_upstream(args, Some(transport)) {
        if let Ok(imp) = fetch_hf_upstream_repo(raw_target, rev.as_deref(), false, args) {
            write_json_pretty(out, &hf_info_json(&imp));
            return Ok(0);
        }
    }

    if let Some(e) = relay_err {
        return Err(e.into());
    }
    Err(format!("no kind-2003 event found for {model_id}").into())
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
