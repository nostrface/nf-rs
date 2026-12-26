//! Swarm health: OpenFace-style classification plus signed kind-2005
//! tracker-scrape reports. Rust parity of `packages/core/src/health.ts`.
//!
//! Health classes by seeder count (OpenFace thresholds):
//!   endangered  < 3, vulnerable 3–9, immortal >= 10.

use crate::event::{finalize_event, verify_event, Event, EventTemplate};
use crate::nip35::now_secs;

pub const SWARM_HEALTH_KIND: u32 = 2005;
pub const TRACKER_SCRAPE_SOURCE: &str = "tracker-scrape";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthClass {
    Endangered,
    Vulnerable,
    Immortal,
}

impl HealthClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            HealthClass::Endangered => "endangered",
            HealthClass::Vulnerable => "vulnerable",
            HealthClass::Immortal => "immortal",
        }
    }
}

/// Lower bounds (inclusive) for each class above `endangered`.
pub const HEALTH_THRESHOLDS: (i64, i64) = (3, 10);

pub fn classify_health(seeders: f64) -> HealthClass {
    // NaN → 0 like Number.isFinite check in TS
    let s = if seeders.is_finite() { seeders } else { 0.0 };
    if s >= HEALTH_THRESHOLDS.1 as f64 {
        HealthClass::Immortal
    } else if s >= HEALTH_THRESHOLDS.0 as f64 {
        HealthClass::Vulnerable
    } else {
        HealthClass::Endangered
    }
}

#[derive(Debug, Clone)]
pub struct SwarmHealthInput {
    pub info_hash_hex: String,
    pub info_hash_v2_hex: Option<String>,
    pub model_id: Option<String>,
    pub seeders: i64,
    pub leechers: i64,
    pub completed: i64,
    pub trackers: Vec<String>,
    pub created_at: Option<i64>,
    pub content: Option<String>,
}

fn assert_count(name: &str, n: i64) -> Result<(), String> {
    if n < 0 {
        return Err(format!("buildSwarmHealthTags: {name} must be a non-negative integer"));
    }
    Ok(())
}

pub fn build_swarm_health_tags(input: &SwarmHealthInput) -> Result<Vec<Vec<String>>, String> {
    let v1 = input.info_hash_hex.to_lowercase();
    if !(v1.len() == 40 && v1.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(format!("buildSwarmHealthTags: invalid infohash \"{}\"", input.info_hash_hex));
    }
    assert_count("seeders", input.seeders)?;
    assert_count("leechers", input.leechers)?;
    assert_count("completed", input.completed)?;
    let mut tags: Vec<Vec<String>> = vec![vec!["x".into(), v1]];
    if let Some(v2) = &input.info_hash_v2_hex {
        let v2 = v2.to_lowercase();
        if !(v2.len() == 64 && v2.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err(format!("buildSwarmHealthTags: invalid v2 infohash \"{}\"", input.info_hash_v2_hex.as_deref().unwrap_or("")));
        }
        tags.push(vec!["i".into(), format!("btmh:1220{v2}")]);
    }
    if let Some(m) = &input.model_id {
        tags.push(vec!["t".into(), m.clone()]);
    }
    tags.push(vec!["source".into(), TRACKER_SCRAPE_SOURCE.into()]);
    tags.push(vec!["seeders".into(), input.seeders.to_string()]);
    tags.push(vec!["leechers".into(), input.leechers.to_string()]);
    tags.push(vec!["completed".into(), input.completed.to_string()]);
    for t in &input.trackers {
        tags.push(vec!["tracker".into(), t.clone()]);
    }
    Ok(tags)
}

pub fn create_swarm_health_event(input: &SwarmHealthInput, secret_key: &[u8; 32]) -> Result<Event, String> {
    let template = EventTemplate {
        kind: SWARM_HEALTH_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags: build_swarm_health_tags(input)?,
        content: input.content.clone().unwrap_or_default(),
    };
    Ok(finalize_event(&template, secret_key))
}

#[derive(Debug)]
pub struct ParsedSwarmHealth {
    pub event: Event,
    pub pubkey: String,
    pub info_hash_hex: String,
    pub info_hash_v2_hex: Option<String>,
    pub model_id: Option<String>,
    pub seeders: i64,
    pub leechers: i64,
    pub completed: i64,
    pub trackers: Vec<String>,
    /// event created_at (unix seconds)
    pub scraped_at: i64,
    pub health: HealthClass,
}

fn count(event: &Event, name: &str) -> Option<i64> {
    let v = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some(name))
        .and_then(|t| t.get(1))?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// Parse a signed kind-2005 tracker-scrape report; None for anything else
/// (plain seeding statuses, bad signatures, missing/invalid counts).
pub fn parse_swarm_health_event(event: &Event) -> Option<ParsedSwarmHealth> {
    parse_swarm_health_event_with_opts(event, true)
}

/// Parse a kind-2005 tracker-scrape report, optionally skipping BIP-340
/// signature re-verification for events already verified on relay ingest.
pub fn parse_swarm_health_event_with_opts(
    event: &Event,
    verify_signature: bool,
) -> Option<ParsedSwarmHealth> {
    if event.kind != SWARM_HEALTH_KIND {
        return None;
    }
    if !event.tags.iter().any(|t| t.first().map(|s| s.as_str()) == Some("source") && t.get(1).map(|s| s == TRACKER_SCRAPE_SOURCE).unwrap_or(false)) {
        return None;
    }
    if verify_signature && !verify_event(event) {
        return None;
    }
    let x = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
        .and_then(|t| t.get(1))
        .map(|s| s.to_lowercase());
    let x = x?;
    if !(x.len() == 40 && x.bytes().all(|b| b.is_ascii_hexdigit())) {
        return None;
    }
    let seeders = count(event, "seeders")?;
    let leechers = count(event, "leechers")?;
    let completed = count(event, "completed")?;
    let btmh = event
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("i"))
        .and_then(|t| t.get(1))
        .filter(|s| s.starts_with("btmh:1220"));
    let prefix = "btmh:1220";
    let v2 = btmh.map(|s| s[prefix.len()..].to_lowercase());
    let info_hash_v2_hex = v2
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let trackers = event
        .tags
        .iter()
        .filter(|t| t.first().map(|s| s.as_str()) == Some("tracker"))
        .filter_map(|t| t.get(1))
        .filter(|s| !s.is_empty())
        .cloned()
        .collect();
    Some(ParsedSwarmHealth {
        event: event.clone(),
        pubkey: event.pubkey.clone(),
        info_hash_hex: x,
        info_hash_v2_hex,
        model_id: event
            .tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some("t"))
            .and_then(|t| t.get(1))
            .cloned(),
        seeders,
        leechers,
        completed,
        trackers,
        scraped_at: event.created_at,
        health: classify_health(seeders as f64),
    })
}

/// Newest valid scrape report per v1 infohash, optionally restricted to
/// trusted reporter pubkeys.
pub fn latest_swarm_health(events: &[Event], trusted_pubkeys: Option<&[String]>) -> Vec<(String, ParsedSwarmHealth)> {
    let trusted: Option<Vec<&str>> = trusted_pubkeys.map(|v| v.iter().map(|s| s.as_str()).collect());
    let mut out: Vec<(String, ParsedSwarmHealth)> = Vec::new();
    for ev in events {
        let Some(p) = parse_swarm_health_event(ev) else { continue };
        if let Some(t) = &trusted {
            if !t.contains(&p.pubkey.as_str()) {
                continue;
            }
        }
        match out.iter().position(|(ih, _)| *ih == p.info_hash_hex) {
            Some(pos) => {
                if p.scraped_at > out[pos].1.scraped_at {
                    out[pos] = (p.info_hash_hex.clone(), p);
                }
            }
            None => out.push((p.info_hash_hex.clone(), p)),
        }
    }
    out
}