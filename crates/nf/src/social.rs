//! Social commands — parity of apps/cli/src/social.ts (kinds 2004/2005/1984).

use std::io::Write;

use serde_json::{json, Value};

use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::relay::{query_model_events, RelayTransport, PublishJson};
use crate::util::write_json_pretty;

pub fn resolve_model_event(
    model_id: &str,
    relays: &[String],
    transport: &dyn RelayTransport,
) -> Res<nf_core::nip35::ParsedModelEvent> {
    if relays.is_empty() {
        return Err("no relays configured (use --relay or --relays)".into());
    }
    let target_lower = model_id.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&target_lower);
    let filter = if by_oap {
        json!({"#i": [&target_lower]})
    } else {
        json!({"#d": [model_id]})
    };
    let mut events = query_model_events(transport, relays, filter, 15_000)?;
    let mut best_idx: Option<usize> = None;
    for (i, ev) in events.iter().enumerate() {
        let matched = if by_oap {
            ev.oap_content_id
                .as_deref()
                .map(|id| id.eq_ignore_ascii_case(&target_lower))
                .unwrap_or(false)
        } else {
            ev.model_id == model_id
        };
        if !matched {
            continue;
        }
        let better = match best_idx {
            None => true,
            Some(b) => {
                let cur_official = ev
                    .event
                    .pubkey
                    .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
                let best_official = events[b]
                    .event
                    .pubkey
                    .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
                (cur_official, ev.event.created_at) > (best_official, events[b].event.created_at)
            }
        };
        if better {
            best_idx = Some(i);
        }
    }
    let Some(idx) = best_idx else {
        return Err(format!(
            "no kind-2003 event found for {model_id} on the configured relays"
        )
        .into());
    };
    Ok(events.swap_remove(idx))
}

fn social_result_json(
    kind: u32,
    parsed: &nf_core::nip35::ParsedModelEvent,
    event: &nf_core::event::Event,
    publish: &PublishJson,
) -> Value {
    json!({
        "ok": true,
        "kind": kind,
        "modelId": parsed.model_id,
        "modelEventId": parsed.event.id,
        "infoHash": parsed.info_hash_hex,
        "event": serde_json::to_value(event).expect("event serializes"),
        "publish": publish,
    })
}

pub fn run_comment(
    model_id: &str,
    relays: &[String],
    nsec: &str,
    content: Option<&str>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let content = match content {
        Some(c) => c,
        None => return Err("comment: --content is required".into()),
    };
    let parsed = resolve_model_event(model_id, relays, transport)?;
    let secret = decode_secret_key(nsec).map_err(|e| format!("comment: {e}"))?;
    let ev = nf_core::social::create_comment_event(
        &nf_core::social::CommentInput {
            root_event_id: parsed.event.id.clone(),
            root_relay_hint: None,
            model_address: Some(model_id.to_string()),
            publisher_pubkey: Some(parsed.event.pubkey.clone()),
            content: content.to_string(),
            created_at: None,
        },
        &secret,
    )
    .map_err(|e| format!("comment: {e}"))?;
    let publish = transport.publish(relays, 30_000, &ev)?;
    write_json_pretty(
        out,
        &social_result_json(nf_core::social::COMMENT_EVENT_KIND, &parsed, &ev, &publish),
    );
    Ok(0)
}

pub fn run_seed_status(
    model_id: &str,
    relays: &[String],
    nsec: &str,
    seeding: bool,
    slices: &[String],
    content: Option<&str>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let parsed = resolve_model_event(model_id, relays, transport)?;
    let secret = decode_secret_key(nsec).map_err(|e| format!("seed-status: {e}"))?;
    let mut norm_slices: Vec<String> = Vec::new();
    for raw in slices {
        if let Some(norm) = nf_core::slices::normalize_slice_id(raw) {
            if !norm_slices.iter().any(|s| s == &norm) {
                norm_slices.push(norm);
            }
        }
    }
    let note = content.map(|s| s.to_string()).unwrap_or_else(|| {
        if seeding {
            if !norm_slices.is_empty() {
                format!("seeding slices {}", norm_slices.join(","))
            } else {
                "seeding".to_string()
            }
        } else {
            "stopped".to_string()
        }
    });
    let ev = nf_core::social::create_seeding_status_event(
        &nf_core::social::SeedingStatusInput {
            info_hash_hex: parsed.info_hash_hex.clone(),
            model_id: model_id.to_string(),
            note: Some(note),
            slices: norm_slices,
            created_at: None,
        },
        &secret,
    )
    .map_err(|e| format!("seed-status: {e}"))?;
    let publish = transport.publish(relays, 30_000, &ev)?;
    write_json_pretty(
        out,
        &social_result_json(nf_core::social::SEEDING_STATUS_KIND, &parsed, &ev, &publish),
    );
    Ok(0)
}

pub fn run_report(
    model_id: &str,
    relays: &[String],
    nsec: &str,
    report_type: &str,
    content: Option<&str>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let parsed = resolve_model_event(model_id, relays, transport)?;
    let secret = decode_secret_key(nsec).map_err(|e| format!("report: {e}"))?;
    let _note = content.map(|s| s.to_string()).unwrap_or_else(|| report_type.to_string());
    let ev = nf_core::social::create_report_event(
        &nf_core::social::ReportInput {
            report_type: report_type.to_string(),
            event_id: parsed.event.id.clone(),
            target_pubkey: parsed.event.pubkey.clone(),
            info_hash_hex: Some(parsed.info_hash_hex.clone()),
            relay_hint: None,
            created_at: None,
        },
        &secret,
    )
    .map_err(|e| format!("report: {e}"))?;
    let publish = transport.publish(relays, 30_000, &ev)?;
    write_json_pretty(
        out,
        &social_result_json(nf_core::social::REPORT_EVENT_KIND, &parsed, &ev, &publish),
    );
    Ok(0)
}