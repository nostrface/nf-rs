//! `nf scrape` — parity of apps/cli/src/scrape.ts output shape.
//! Tracker HTTP scraping is deferred with the engine (offline), so seeders /
//! leechers fall back to the event tags and `known` is false until a tracker
//! responds. The JSON keys and the no-events non-zero exit match the reference.

use std::io::Write;

use serde_json::{json, Value};

use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::relay::{query_model_events, RelayTransport};
use crate::util::write_json_pretty;

pub struct ScrapeInput {
    pub model_id: Option<String>,
    pub all: bool,
    pub relays: Vec<String>,
    pub revision: Option<String>,
    pub authors: Vec<String>,
    pub trackers: Vec<String>,
    pub no_default_trackers: bool,
    pub timeout_ms: Option<u64>,
    pub publish: bool,
    pub nsec: Option<String>,
}

fn tag_value(parsed: &nf_core::nip35::ParsedModelEvent, name: &str) -> Option<i64> {
    parsed
        .event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some(name))
        .and_then(|t| t.get(1))
        .and_then(|s| s.parse::<i64>().ok())
}

pub fn run_scrape(
    input: &ScrapeInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let author_set: std::collections::HashSet<String> = input
        .authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();
    if !input.authors.is_empty() && author_set.is_empty() {
        return Err("scrape: invalid --author pubkey".into());
    }
    let model_events = query_model_events(transport, &input.relays, json!({}), 30_000)?;
    let mut results: Vec<Value> = Vec::new();
    let mut models: Vec<nf_core::nip35::ParsedModelEvent> = Vec::new();
    for parsed in model_events {
        if let Some(id) = &input.model_id {
            if parsed.model_id != *id {
                continue;
            }
        }
        if !author_set.is_empty()
            && !author_set.contains(&parsed.event.pubkey.to_ascii_lowercase())
        {
            continue;
        }
        if let Some(ref want_rev) = input.revision {
            let ok = match parsed.revision.as_deref() {
                Some(r) => {
                    r.eq_ignore_ascii_case(want_rev)
                        || (want_rev.len() >= 7
                            && r.to_ascii_lowercase().starts_with(&want_rev.to_ascii_lowercase()))
                }
                None => false,
            };
            if !ok {
                continue;
            }
        }
        // Tracker scraping is offline-deferred: seeders/leechers fall back to
        // the event tags, completed/health are unknown, known is false.
        let mut entry = json!({
            "modelId": parsed.model_id,
            "infoHash": parsed.info_hash_hex,
            "seeders": tag_value(&parsed, "seeders").unwrap_or(0),
            "leechers": tag_value(&parsed, "leechers").unwrap_or(0),
            "completed": null,
            "health": null,
            "known": false,
            "trackers": parsed.trackers,
        });
        if let Some(v2) = &parsed.info_hash_v2 {
            entry
                .as_object_mut()
                .unwrap()
                .insert("infoHashV2".into(), json!(v2));
        }
        results.push(entry);
        models.push(parsed);
    }
    if results.is_empty() {
        // scrape.ts:80 — "no kind-2003 events found[ for <id>]" + exit 1
        return Err(match &input.model_id {
            Some(id) => format!("no kind-2003 events found for {id}").into(),
            None => "no kind-2003 events found".to_string().into(),
        });
    }
    // scrape.ts:91-116 — --publish signs kind-2005 swarm-health events
    // (healthEventsFromReports, relay/scrape.ts:429-451) and publishes them;
    // tracker scraping is deferred in this offline build, so swarm counts fall
    // back to the event tags.
    let mut publish: Option<Value> = None;
    if input.publish {
        let nsec = input.nsec.clone().ok_or_else(|| {
            "scrape: --publish requires --nsec nsec1... or NF_NSEC env".to_string()
        })?;
        let secret = decode_secret_key(&nsec).map_err(|e| format!("scrape: {e}"))?;
        let mut ids: Vec<String> = Vec::new();
        let mut accepted = 0u64;
        let mut rejected: Vec<String> = Vec::new();
        for m in &models {
            let health_input = nf_core::health::SwarmHealthInput {
                info_hash_hex: m.info_hash_hex.clone(),
                info_hash_v2_hex: m.info_hash_v2.clone(),
                model_id: Some(m.model_id.clone()),
                seeders: tag_value(m, "seeders").unwrap_or(0),
                leechers: tag_value(m, "leechers").unwrap_or(0),
                completed: 0,
                trackers: m.trackers.clone(),
                created_at: None,
                content: None,
            };
            let ev = match nf_core::health::create_swarm_health_event(&health_input, &secret) {
                Ok(e) => e,
                Err(_) => continue, // skipped (invalid infohash etc.)
            };
            let id = ev.id.clone();
            match transport.publish(&input.relays, 30_000, &ev) {
                Ok(res) if res.accepted => accepted += 1,
                _ => rejected.push(id.clone()),
            }
            ids.push(id);
        }
        let mut p = json!({
            "events": ids.len(),
            "accepted": accepted,
            "skipped": models.len() - ids.len(),
            "ids": ids,
        });
        if !rejected.is_empty() {
            p.as_object_mut().unwrap().insert("rejected".into(), json!(rejected));
        }
        publish = Some(p);
    }
    let mut out_json = json!({"ok": true, "count": results.len(), "results": results});
    if let Some(p) = publish {
        out_json
            .as_object_mut()
            .unwrap()
            .insert("publish".into(), p);
    }
    write_json_pretty(out, &out_json);
    Ok(0)
}