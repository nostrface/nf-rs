//! Event validation, retention buckets, replacement keys, and NIP-01 filter matching.
//! Exact protocol parity with `open-weights/server/relay/src/index.ts`.

use std::collections::HashSet;

use nf_core::{
    is_valid_oap_content_id, parse_model_event_with_opts, parse_weight_patch_event_with_opts,
    Event, OAP_LEGACY_MANIFEST_EVENT_KIND, OAP_LOCATION_EVENT_KIND, OAP_MANIFEST_EVENT_KIND,
    SWARM_HEALTH_KIND, TRACKER_SCRAPE_SOURCE, WEIGHT_PATCH_EVENT_KIND,
};
use serde_json::Value;

pub const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_EVENT_BYTES: usize = 512 * 1024;
pub const MAX_MANIFEST_EVENT_BYTES: usize = MAX_PAYLOAD_BYTES - 4096;
pub const MAX_FUTURE_SKEW_SEC: i64 = 600;
pub const MAX_FILTERS_PER_REQ: usize = 10;
pub const MAX_FILTER_ARRAY_LEN: usize = 256;
pub const MAX_KEYS_PER_FILTER: usize = 32;
pub const MAX_SUBS_PER_CONN: usize = 20;
pub const MAX_REQ_LIMIT: usize = 10_000;
pub const DELETION_KIND: u32 = 5;
pub const REACTION_EVENT_KIND: u32 = 7;

/// Large multi-thousand-file models/datasets (e.g. 5,500+ parquet/voice files) and
/// Weightless GLP GGUF kind-2006 steering patches legitimately reach ~1.35-1.9 MiB
/// inside a 2 MiB NIP-01 frame; all other kinds stay capped at 512 KiB.
pub fn max_event_bytes_for_kind(kind: u32) -> usize {
    if kind == 2003
        || kind == WEIGHT_PATCH_EVENT_KIND
        || kind == OAP_MANIFEST_EVENT_KIND
        || kind == OAP_LEGACY_MANIFEST_EVENT_KIND
    {
        MAX_MANIFEST_EVENT_BYTES
    } else {
        MAX_EVENT_BYTES
    }
}

const MAX_NIP28_META_CHARS: usize = 8192;
const MAX_NIP28_MSG_CHARS: usize = 2000;
const MAX_GIFTWRAP_CONTENT_CHARS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionGroup {
    Archive,
    Catalog,
    Location,
    Health,
    Reactions,
    Patches,
    Spaces,
    GiftWrap,
    Chat,
    Other,
}

impl RetentionGroup {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Catalog => "catalog",
            Self::Location => "location",
            Self::Health => "health",
            Self::Reactions => "reactions",
            Self::Patches => "patches",
            Self::Spaces => "spaces",
            Self::GiftWrap => "giftwrap",
            Self::Chat => "chat",
            Self::Other => "other",
        }
    }

    pub fn default_limit(&self, chat_limit: Option<usize>) -> usize {
        match self {
            Self::Archive => 20_000,
            Self::Catalog => 20_000,
            Self::Location => 20_000,
            Self::Health => 25_000,
            Self::Reactions => 50_000,
            Self::Patches => 5_000,
            Self::Spaces => 2_000,
            Self::GiftWrap => 2_000,
            Self::Chat => chat_limit.unwrap_or(2_000),
            Self::Other => 10_000,
        }
    }
}

pub fn retention_group(kind: u32) -> RetentionGroup {
    match kind {
        2003 => RetentionGroup::Archive,
        k if k == OAP_MANIFEST_EVENT_KIND || k == OAP_LEGACY_MANIFEST_EVENT_KIND => {
            RetentionGroup::Catalog
        }
        k if k == OAP_LOCATION_EVENT_KIND => RetentionGroup::Location,
        k if k == SWARM_HEALTH_KIND => RetentionGroup::Health,
        k if k == REACTION_EVENT_KIND => RetentionGroup::Reactions,
        k if k == WEIGHT_PATCH_EVENT_KIND => RetentionGroup::Patches,
        15128 | 34128 | 35128 => RetentionGroup::Spaces,
        1059 => RetentionGroup::GiftWrap,
        40 | 41 | 42 => RetentionGroup::Chat,
        _ => RetentionGroup::Other,
    }
}

pub fn is_ephemeral_kind(kind: u32) -> bool {
    (20_000..30_000).contains(&kind)
}

pub fn is_allowed_stored_kind(kind: u32) -> bool {
    matches!(
        kind,
        0 | 1
            | 3
            | 5
            | 7
            | 40
            | 41
            | 42
            | 1059
            | 1984
            | 2003
            | 2004
            | 2005
            | 2006
            | 3420
            | 9042
            | 9044
            | 9734
            | 9735
            | 10002
            | 10063
            | 10133
            | 13420
            | 15128
            | 33420
            | 34128
            | 35128
    )
}

pub fn is_participant_kind(kind: u32) -> bool {
    matches!(
        kind,
        2003 | 2004
            | 2005
            | 2006
            | 3420
            | 10133
            | 13420
            | 15128
            | 33420
            | 34128
            | 35128
    )
}

/// True if this event kind affects HTTP `/stats.json`, `/catalog-index.json`, `/snapshot.json`, or `/patches.json`.
pub fn affects_http_views(kind: u32) -> bool {
    matches!(kind, 5 | 7 | 2003 | 2005 | 2006)
}

pub fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_hex_40_or_64(s: &str) -> bool {
    is_hex_len(s, 40) || is_hex_len(s, 64)
}

pub fn tracker_scrape_key(event: &Event) -> Option<String> {
    if event.kind != SWARM_HEALTH_KIND {
        return None;
    }
    let is_scrape = event.tags.iter().any(|t| {
        t.first().map(|s| s.as_str()) == Some("source")
            && t.get(1).map(|s| s.as_str()) == Some(TRACKER_SCRAPE_SOURCE)
    });
    if !is_scrape {
        return None;
    }
    let x = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
        .and_then(|t| t.get(1))
        .map(|s| s.to_ascii_lowercase())?;
    if x.is_empty() {
        return None;
    }
    Some(format!("{}:{x}", event.pubkey.to_ascii_lowercase()))
}

fn extract_nip28_root_channel_id(event: &Event) -> Option<String> {
    for t in &event.tags {
        if t.first().map(|s| s.as_str()) == Some("e")
            && t.get(1).map(|v| is_hex_len(v, 64)).unwrap_or(false)
            && t.get(3).map(|m| m.as_str()) == Some("root")
        {
            return Some(t[1].to_ascii_lowercase());
        }
    }
    for t in &event.tags {
        if t.first().map(|s| s.as_str()) == Some("e")
            && t.get(1).map(|v| is_hex_len(v, 64)).unwrap_or(false)
        {
            return Some(t[1].to_ascii_lowercase());
        }
    }
    None
}

pub fn is_valid_oap_relay_event(event: &Event) -> bool {
    let oap_ver = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("oap"))
        .and_then(|t| t.get(1))
        .map(|s| s.as_str())
        .unwrap_or("");
    if oap_ver.is_empty() {
        return false;
    }

    if event.kind == OAP_MANIFEST_EVENT_KIND || event.kind == OAP_LEGACY_MANIFEST_EVENT_KIND {
        let rec_type = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("t_oap"))
            .and_then(|t| t.get(1))
            .map(|s| s.as_str())
            .unwrap_or("");
        if !matches!(rec_type, "manifest" | "keyset" | "event") {
            return false;
        }
        let x = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
            .and_then(|t| t.get(1))
            .map(|s| s.as_str())
            .unwrap_or("");
        if !is_hex_len(x, 64) {
            return false;
        }
        if rec_type == "manifest" {
            let c_oap = event
                .tags
                .iter()
                .find(|t| t.first().map(|s| s.as_str()) == Some("c_oap"))
                .and_then(|t| t.get(1))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if c_oap.is_empty() || !is_valid_oap_content_id(&c_oap) {
                return false;
            }
        }
        return matches!(serde_json::from_str::<Value>(&event.content), Ok(Value::Object(_)));
    }

    if event.kind == OAP_LOCATION_EVENT_KIND {
        let d = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("d"))
            .and_then(|t| t.get(1))
            .map(|s| s.as_str())
            .unwrap_or("");
        let c_oap = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("c_oap"))
            .and_then(|t| t.get(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if d.is_empty() || !is_valid_oap_content_id(&c_oap) {
            return false;
        }
        return matches!(
            serde_json::from_str::<Value>(&event.content),
            Ok(Value::Object(map)) if map.get("type").and_then(|v| v.as_str()) == Some("location")
        );
    }

    false
}

pub fn is_valid_nip28_chat_event(event: &Event) -> bool {
    match event.kind {
        40 => {
            if event.content.chars().count() > MAX_NIP28_META_CHARS {
                return false;
            }
            matches!(serde_json::from_str::<Value>(&event.content), Ok(Value::Object(_)))
        }
        41 => {
            if event.content.chars().count() > MAX_NIP28_META_CHARS {
                return false;
            }
            if extract_nip28_root_channel_id(event).is_none() {
                return false;
            }
            matches!(serde_json::from_str::<Value>(&event.content), Ok(Value::Object(_)))
        }
        42 => {
            if extract_nip28_root_channel_id(event).is_none() {
                return false;
            }
            !event.content.trim().is_empty()
                && event.content.chars().count() <= MAX_NIP28_MSG_CHARS
        }
        _ => false,
    }
}

pub fn is_valid_reaction_event(event: &Event) -> bool {
    if event.content.chars().count() > 16 {
        return false;
    }
    let k = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("k"))
        .and_then(|t| t.get(1))
        .map(|s| s.as_str());
    if k != Some("2003") {
        return false;
    }
    let x = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
        .and_then(|t| t.get(1))
        .map(|s| s.trim())
        .unwrap_or("");
    is_hex_40_or_64(x)
}

pub fn is_valid_nip59_gift_wrap(
    event: &Event,
    known_participants: Option<&HashSet<String>>,
) -> bool {
    let trimmed = event.content.trim();
    if trimmed.is_empty() || event.content.len() > MAX_GIFTWRAP_CONTENT_CHARS {
        return false;
    }
    if event.tags.is_empty() || event.tags.len() > 4 {
        return false;
    }
    let mut has_known = known_participants.is_none();
    for t in &event.tags {
        if t.first().map(|s| s.as_str()) != Some("p") {
            return false;
        }
        let Some(pk) = t.get(1) else {
            return false;
        };
        if !is_hex_len(pk, 64) {
            return false;
        }
        if !has_known {
            if let Some(set) = known_participants {
                if set.contains(&pk.to_ascii_lowercase()) {
                    has_known = true;
                }
            }
        }
    }
    has_known
}

pub fn replacement_key(event: &Event) -> Option<String> {
    let pk = event.pubkey.to_ascii_lowercase();
    if event.kind == REACTION_EVENT_KIND {
        let x = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
            .and_then(|t| t.get(1))
            .map(|s| s.trim().to_ascii_lowercase())?;
        return if is_hex_40_or_64(&x) {
            Some(format!("7:{pk}:{x}"))
        } else {
            None
        };
    }
    if event.kind == 41 {
        let root_e = extract_nip28_root_channel_id(event)?;
        return Some(format!("nip28:41:{pk}:{root_e}"));
    }
    if event.kind == 2003 {
        let x = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
            .and_then(|t| t.get(1))
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| {
                // Support BEP-52 v2-only `btmh` manifests
                event
                    .tags
                    .iter()
                    .find(|t| t.first().map(|s| s.as_str()) == Some("btmh"))
                    .and_then(|t| t.get(1))
                    .map(|s| s.to_ascii_lowercase())
            })?;
        return if !x.is_empty() {
            Some(format!("2003:{pk}:{x}"))
        } else {
            None
        };
    }
    if event.kind == OAP_MANIFEST_EVENT_KIND || event.kind == OAP_LEGACY_MANIFEST_EVENT_KIND {
        let x = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
            .and_then(|t| t.get(1))
            .map(|s| s.to_ascii_lowercase())?;
        return if !x.is_empty() {
            Some(format!("oap:{}:{pk}:{x}", event.kind))
        } else {
            None
        };
    }
    if let Some(scrape) = tracker_scrape_key(event) {
        return Some(format!("scrape:{scrape}"));
    }
    if event.kind == 0 || event.kind == 3 || (10_000..20_000).contains(&event.kind) {
        return Some(format!("rep:{}:{pk}", event.kind));
    }
    if (30_000..40_000).contains(&event.kind) {
        let d = event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("d"))
            .and_then(|t| t.get(1))
            .map(|s| s.as_str())
            .unwrap_or("");
        return Some(format!("addr:{}:{pk}:{d}", event.kind));
    }
    None
}

/// Validate a non-ephemeral stored event's structure (assuming signature was or will be checked).
pub fn validate_stored_event_structure(
    event: &Event,
    known_participants: Option<&HashSet<String>>,
) -> Result<(), &'static str> {
    if !is_allowed_stored_kind(event.kind) {
        return Err("restricted: kind not accepted by this relay");
    }
    if event.kind == 2003 && parse_model_event_with_opts(event, false).is_none() {
        return Err("invalid: malformed kind-2003 model event");
    }
    if (event.kind == OAP_MANIFEST_EVENT_KIND
        || event.kind == OAP_LEGACY_MANIFEST_EVENT_KIND
        || event.kind == OAP_LOCATION_EVENT_KIND)
        && !is_valid_oap_relay_event(event)
    {
        return Err("invalid: malformed OAP event");
    }
    if (event.kind == 40 || event.kind == 41 || event.kind == 42)
        && !is_valid_nip28_chat_event(event)
    {
        return Err("invalid: malformed NIP-28 chat event");
    }
    if event.kind == REACTION_EVENT_KIND && !is_valid_reaction_event(event) {
        return Err("invalid: malformed NIP-25 reaction event");
    }
    if event.kind == WEIGHT_PATCH_EVENT_KIND
        && parse_weight_patch_event_with_opts(event, false).is_none()
    {
        return Err("invalid: malformed kind-2006 weight patch event");
    }
    if event.kind == 1059 && !is_valid_nip59_gift_wrap(event, known_participants) {
        return Err(
            "restricted: kind-1059 gift-wrap must be <=8KB NIP-59 addressed to a NostrFace participant",
        );
    }
    Ok(())
}

/// Validate a single NIP-01 `REQ` filter object against DoS bounds:
/// - at most `MAX_KEYS_PER_FILTER` (32) keys per filter
/// - every filter array (`ids`, `authors`, `kinds`, `#<tag>`) has at most
///   `MAX_FILTER_ARRAY_LEN` (256) items so a hostile REQ cannot blow SQLite
///   variable limits or exhaust memory.
pub fn validate_req_filter(filter: &serde_json::Map<String, Value>) -> Result<(), &'static str> {
    if filter.len() > MAX_KEYS_PER_FILTER {
        return Err("invalid: filter has too many keys");
    }
    for (k, v) in filter {
        if let Some(arr) = v.as_array() {
            if arr.len() > MAX_FILTER_ARRAY_LEN {
                return Err("invalid: filter array exceeds maximum length (256)");
            }
        } else if k.starts_with('#') || matches!(k.as_str(), "ids" | "authors" | "kinds") {
            return Err("invalid: filter list field must be an array");
        }
    }
    Ok(())
}

/// NIP-01 filter matching parity (`ids`, `kinds`, `author`, `authors`, `since`, `until`, `#<tag>`).
pub fn matches_filter(event: &Event, filter: &serde_json::Map<String, Value>) -> bool {
    if let Some(ids) = filter.get("ids") {
        let Some(arr) = ids.as_array() else {
            return false;
        };
        if !arr.iter().any(|v| v.as_str() == Some(event.id.as_str())) {
            return false;
        }
    }
    if let Some(kinds) = filter.get("kinds") {
        let Some(arr) = kinds.as_array() else {
            return false;
        };
        if !arr.iter().any(|v| v.as_u64() == Some(event.kind as u64)) {
            return false;
        }
    }
    if let Some(author) = filter.get("author").and_then(|v| v.as_str()) {
        if event.pubkey != author {
            return false;
        }
    }
    if let Some(authors) = filter.get("authors").and_then(|v| v.as_array()) {
        if !authors.is_empty()
            && !authors
                .iter()
                .any(|v| v.as_str() == Some(event.pubkey.as_str()))
        {
            return false;
        }
    }
    if let Some(since) = filter.get("since").and_then(|v| v.as_i64()) {
        if event.created_at < since {
            return false;
        }
    }
    if let Some(until) = filter.get("until").and_then(|v| v.as_i64()) {
        if event.created_at > until {
            return false;
        }
    }
    for (k, val) in filter {
        let Some(tag_name) = k.strip_prefix('#') else {
            continue;
        };
        if tag_name.is_empty() {
            continue;
        }
        let Some(wanted) = val.as_array() else {
            return false;
        };
        let matched = event.tags.iter().any(|t| {
            t.first().map(|s| s.as_str()) == Some(tag_name)
                && t.get(1)
                    .map(|tv| wanted.iter().any(|w| w.as_str() == Some(tv.as_str())))
                    .unwrap_or(false)
        });
        if !matched {
            return false;
        }
    }
    true
}
