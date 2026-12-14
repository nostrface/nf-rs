//! Social & coordination events + trust classification.
//!
//! Rust parity of `packages/core/src/social.ts`:
//!  - kind 2004  comments on a model event
//!  - kind 2005  "I'm seeding this" status
//!  - kind 1984  NIP-56 report
//!  - kind 10000 mute list
//!  - verify_signed_event and classify_trust

use crate::event::{finalize_event, verify_event, Event, EventTemplate};
use crate::nip35::now_secs;

pub const COMMENT_EVENT_KIND: u32 = 2004;
pub const SEEDING_STATUS_KIND: u32 = 2005;
pub const REPORT_EVENT_KIND: u32 = 1984;
pub const MUTE_LIST_KIND: u32 = 10000;

/// Strict signature check.
pub fn verify_signed_event(event: Option<&Event>) -> bool {
    match event {
        None => false,
        Some(ev) => verify_event(ev),
    }
}

// ---------------------------------------------------------------------------
// kind 2004 — comments
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct CommentInput {
    /// id of the kind-2003 model event this comment replies to
    pub root_event_id: String,
    /// optional relay hint for the root event
    pub root_relay_hint: Option<String>,
    /// model address (e.g. "org/model") → `a` tag
    pub model_address: Option<String>,
    /// publisher of the root event → `p` tag
    pub publisher_pubkey: Option<String>,
    /// comment text
    pub content: String,
    pub created_at: Option<i64>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn build_comment_tags(input: &CommentInput) -> Result<Vec<Vec<String>>, String> {
    if !is_hex64(&input.root_event_id.to_lowercase()) {
        return Err(format!("buildCommentTags: invalid root event id \"{}\"", input.root_event_id));
    }
    let mut tags: Vec<Vec<String>> = vec![vec![
        "e".into(),
        input.root_event_id.to_lowercase(),
        input.root_relay_hint.clone().unwrap_or_default(),
        "root".into(),
    ]];
    if let Some(a) = &input.model_address {
        tags.push(vec!["a".into(), a.clone()]);
    }
    if let Some(p) = &input.publisher_pubkey {
        tags.push(vec!["p".into(), p.to_lowercase()]);
    }
    Ok(tags)
}

/// Create and sign a kind-2004 comment.
pub fn create_comment_event(input: &CommentInput, secret_key: &[u8; 32]) -> Result<Event, String> {
    let template = EventTemplate {
        kind: COMMENT_EVENT_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags: build_comment_tags(input)?,
        content: input.content.clone(),
    };
    Ok(finalize_event(&template, secret_key))
}

#[derive(Debug)]
pub struct ParsedCommentEvent {
    pub event: Event,
    pub root_event_id: String,
    pub model_address: Option<String>,
    pub publisher_pubkey: Option<String>,
    pub content: String,
}

/// Verify signature (strict) and extract comment fields; None on bad input.
pub fn parse_comment_event(event: &Event) -> Option<ParsedCommentEvent> {
    if event.kind != COMMENT_EVENT_KIND {
        return None;
    }
    if !verify_signed_event(Some(event)) {
        return None;
    }
    let root = event.tags.iter().find(|t| t.first().map(|s| s.as_str()) == Some("e"))?.get(1)?;
    let content = event.content.trim().to_string();
    if root.is_empty() || content.is_empty() {
        return None;
    }
    Some(ParsedCommentEvent {
        event: event.clone(),
        root_event_id: root.to_lowercase(),
        model_address: event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("a"))
            .and_then(|t| t.get(1))
            .cloned(),
        publisher_pubkey: event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("p"))
            .and_then(|t| t.get(1))
            .map(|s| s.to_lowercase()),
        content: event.content.clone(),
    })
}

// ---------------------------------------------------------------------------
// kind 2005 — "I'm seeding this" status
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct SeedingStatusInput {
    pub info_hash_hex: String,
    pub model_id: String,
    /// optional free-form note (e.g. client/version)
    pub note: Option<String>,
    /// optional BEP-47/52 slice IDs (e.g. ["s00", "s03"]) when partial-slice seeding; empty for full archive
    pub slices: Vec<String>,
    pub created_at: Option<i64>,
}

pub fn build_seeding_status_tags(input: &SeedingStatusInput) -> Result<Vec<Vec<String>>, String> {
    let info_hash_hex = input.info_hash_hex.to_lowercase();
    if !is_hex_len_range(&info_hash_hex) {
        return Err(format!("buildSeedingStatusTags: invalid infohash \"{}\"", input.info_hash_hex));
    }
    let mut tags = vec![vec!["x".into(), info_hash_hex], vec!["t".into(), input.model_id.clone()]];
    let mut seen_slices: Vec<String> = Vec::new();
    for raw in &input.slices {
        if let Some(norm) = crate::slices::normalize_slice_id(raw) {
            if !seen_slices.iter().any(|s| s == &norm) {
                seen_slices.push(norm.clone());
                tags.push(vec!["slice".into(), norm]);
            }
        }
    }
    Ok(tags)
}

fn is_hex_len_range(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn create_seeding_status_event(input: &SeedingStatusInput, secret_key: &[u8; 32]) -> Result<Event, String> {
    let template = EventTemplate {
        kind: SEEDING_STATUS_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags: build_seeding_status_tags(input)?,
        content: input.note.clone().unwrap_or_default(),
    };
    Ok(finalize_event(&template, secret_key))
}

#[derive(Debug, Clone)]
pub struct ParsedSeedingStatus {
    pub event: Event,
    pub info_hash_hex: String,
    pub model_id: String,
    pub note: String,
    /// BEP-47/52 slice IDs announced by a partial seeder (empty ⇒ full archive seeder).
    pub slices: Vec<String>,
}

pub fn parse_seeding_status_event(event: &Event) -> Option<ParsedSeedingStatus> {
    if event.kind != SEEDING_STATUS_KIND {
        return None;
    }
    if !verify_signed_event(Some(event)) {
        return None;
    }
    let tag = |n: &str| event.tags.iter().find(|t| t.first().map(|s| s.as_str()) == Some(n)).and_then(|t| t.get(1));
    let info_hash_hex = tag("x")?;
    let model_id = tag("t")?;
    if info_hash_hex.is_empty() || model_id.is_empty() {
        return None;
    }
    let mut slices: Vec<String> = Vec::new();
    for t in &event.tags {
        if t.first().map(|s| s.as_str()) != Some("slice") {
            continue;
        }
        if let Some(raw) = t.get(1) {
            if let Some(norm) = crate::slices::normalize_slice_id(raw) {
                if !slices.iter().any(|s| s == &norm) {
                    slices.push(norm);
                }
            }
        }
    }
    Some(ParsedSeedingStatus {
        event: event.clone(),
        info_hash_hex: info_hash_hex.to_lowercase(),
        model_id: model_id.clone(),
        note: event.content.clone(),
        slices,
    })
}

// ---------------------------------------------------------------------------
// kind 1984 — NIP-56 reports
// ---------------------------------------------------------------------------

/// NIP-56 standard report types (free-form values also allowed).
pub const REPORT_TYPES: &[&str] = &["spam", "nudity", "illegal", "doxxing", "impersonation", "other"];

#[derive(Debug, Clone)]
pub struct ReportInput {
    /// NIP-56 report type, e.g. "spam"
    pub report_type: String,
    /// id of the reported event
    pub event_id: String,
    /// pubkey being reported
    pub target_pubkey: String,
    /// infohash of the reported model (optional)
    pub info_hash_hex: Option<String>,
    pub relay_hint: Option<String>,
    pub created_at: Option<i64>,
}

pub fn build_report_tags(input: &ReportInput) -> Result<Vec<Vec<String>>, String> {
    if !is_hex64(&input.event_id.to_lowercase()) {
        return Err(format!("buildReportTags: invalid event id \"{}\"", input.event_id));
    }
    if !is_hex64(&input.target_pubkey.to_lowercase()) {
        return Err(format!("buildReportTags: invalid target pubkey \"{}\"", input.target_pubkey));
    }
    let mut tags: Vec<Vec<String>> = vec![
        vec!["type".into(), input.report_type.clone()],
        vec!["e".into(), input.event_id.to_lowercase(), input.relay_hint.clone().unwrap_or_default(), "report".into()],
        vec!["p".into(), input.target_pubkey.to_lowercase()],
    ];
    if let Some(ih) = &input.info_hash_hex {
        if !is_hex_len_range(&ih.to_lowercase()) {
            return Err(format!("buildReportTags: invalid infohash \"{}\"", ih));
        }
        tags.push(vec!["x".into(), ih.to_lowercase()]);
    }
    Ok(tags)
}

pub fn create_report_event(input: &ReportInput, secret_key: &[u8; 32]) -> Result<Event, String> {
    let template = EventTemplate {
        kind: REPORT_EVENT_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags: build_report_tags(input)?,
        content: String::new(),
    };
    Ok(finalize_event(&template, secret_key))
}

#[derive(Debug)]
pub struct ParsedReport {
    pub event: Event,
    pub report_type: String,
    pub reported_event_id: String,
    pub target_pubkey: String,
    pub info_hash_hex: Option<String>,
}

pub fn parse_report_event(event: &Event) -> Option<ParsedReport> {
    if event.kind != REPORT_EVENT_KIND {
        return None;
    }
    if !verify_signed_event(Some(event)) {
        return None;
    }
    let tag = |n: &str| event.tags.iter().find(|t| t.first().map(|s| s.as_str()) == Some(n)).and_then(|t| t.get(1));
    let report_type = tag("type")?;
    let reported_event_id = tag("e")?;
    let target_pubkey = tag("p")?;
    if report_type.is_empty() || reported_event_id.is_empty() || target_pubkey.is_empty() {
        return None;
    }
    Some(ParsedReport {
        event: event.clone(),
        report_type: report_type.clone(),
        reported_event_id: reported_event_id.to_lowercase(),
        target_pubkey: target_pubkey.to_lowercase(),
        info_hash_hex: tag("x").map(|s| s.to_lowercase()),
    })
}

// ---------------------------------------------------------------------------
// kind 10000 — mute list
// ---------------------------------------------------------------------------

pub fn build_mute_list_tags(pubkeys: &[String]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for p in pubkeys {
        let hex = p.trim().to_lowercase();
        if !is_hex64(&hex) || seen.contains(&hex) {
            continue;
        }
        seen.push(hex.clone());
        out.push(vec!["p".into(), hex]);
    }
    out
}

/// Create and sign a kind-10000 mute list.
pub fn create_mute_list_event(pubkeys: &[String], secret_key: &[u8; 32], created_at: Option<i64>) -> Event {
    finalize_event(
        &EventTemplate {
            kind: MUTE_LIST_KIND,
            created_at: created_at.unwrap_or_else(now_secs),
            tags: build_mute_list_tags(pubkeys),
            content: String::new(),
        },
        secret_key,
    )
}

#[derive(Debug)]
pub struct ParsedMuteList {
    pub event: Event,
    pub pubkeys: Vec<String>,
}

pub fn parse_mute_list_event(event: &Event) -> Option<ParsedMuteList> {
    if event.kind != MUTE_LIST_KIND {
        return None;
    }
    if !verify_signed_event(Some(event)) {
        return None;
    }
    let pubkeys = event
        .tags
        .iter()
        .filter(|t| t.first().map(|s| s.as_str()) == Some("p"))
        .filter_map(|t| t.get(1))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .collect();
    Some(ParsedMuteList { event: event.clone(), pubkeys })
}

// ---------------------------------------------------------------------------
// Trust classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    Verified,
    Followed,
    LowTrust,
}

#[derive(Debug, Clone)]
pub struct TrustAssessmentInput {
    pub event: Event,
    /// is the publisher in the local follow list?
    pub followed: bool,
    /// do all files carry a published SHA-256?
    pub hashes_published: Option<bool>,
    /// is a downloaded copy byte-verified against published hashes?
    pub download_verified: Option<bool>,
}

#[derive(Debug)]
pub struct TrustAssessment {
    pub level: TrustLevel,
    pub signature_valid: bool,
    pub followed: bool,
    pub hashes_published: Option<bool>,
    pub download_verified: Option<bool>,
    pub warnings: Vec<String>,
}

/// Classify a model event's trust.
pub fn classify_trust(input: &TrustAssessmentInput) -> TrustAssessment {
    let signature_valid = verify_signed_event(Some(&input.event));
    let followed = input.followed;
    let mut warnings: Vec<String> = Vec::new();

    if !signature_valid {
        warnings.push("signature invalid — do not trust this event".into());
    }
    if input.hashes_published == Some(false) {
        warnings.push("publisher did not publish SHA-256 hashes for all files".into());
    }
    if input.download_verified == Some(false) {
        warnings.push("downloaded files do NOT match published hashes (hash mismatch)".into());
    }

    let level = if !signature_valid || input.hashes_published == Some(false) || input.download_verified == Some(false) {
        TrustLevel::LowTrust
    } else if followed {
        TrustLevel::Verified
    } else {
        TrustLevel::Followed
    };
    TrustAssessment {
        level,
        signature_valid,
        followed,
        hashes_published: input.hashes_published,
        download_verified: input.download_verified,
        warnings,
    }
}

// ---------------------------------------------------------------------------
// Swarm stats helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmStats {
    pub seeders: u64,
    pub leechers: u64,
}

/// Read optional `seeders`/`leechers` numeric tags from a raw event.
/// Returns None when the event carries no swarm stats.
pub fn swarm_stats_for(event: &Event) -> Option<SwarmStats> {
    let mut seeders: Option<u64> = None;
    let mut leechers: Option<u64> = None;
    for t in &event.tags {
        if t.first().map(|s| s.as_str()) == Some("seeders") {
            if let Some(v) = t.get(1) {
                if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                    seeders = v.parse().ok();
                }
            }
        }
        if t.first().map(|s| s.as_str()) == Some("leechers") {
            if let Some(v) = t.get(1) {
                if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                    leechers = v.parse().ok();
                }
            }
        }
    }
    if seeders.is_none() && leechers.is_none() {
        return None;
    }
    Some(SwarmStats { seeders: seeders.unwrap_or(0), leechers: leechers.unwrap_or(0) })
}