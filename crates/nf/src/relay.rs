//! Relay transport abstraction — the CLI queries/publishes through a
//! `RelayTransport` so cargo tests can inject local fixtures without opening
//! public relays. The default implementation uses `nf_core::RelayPool`.

use serde_json::Value;
use nf_core::event::Event;

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishJson {
    pub accepted: bool,
    pub accepted_by: Vec<String>,
    pub rejected_by: Vec<String>,
}

pub trait RelayTransport {
    /// REQ a filter on every relay; returns signature-verified events.
    fn query(&self, relays: &[String], timeout_ms: u64, filter: &Value) -> Result<Vec<Event>, String>;
    /// Publish a signed event; resolves once every relay answered OK (or timeout).
    fn publish(&self, relays: &[String], timeout_ms: u64, event: &Event) -> Result<PublishJson, String>;
    /// Whether live upstream Hugging Face calls are allowed by default (true for PoolTransport, false for offline mocks).
    fn allows_live_upstream(&self) -> bool {
        false
    }
}

/// Default transport: real WebSocket relay pool via nf-core, with automatic
/// loopback/LAN-first short-circuiting and write-through caching so users running
/// a local/LAN `nf-relay` (`nf ui` Local Relay or `nf relay`) take load off public relays.
pub struct PoolTransport;

/// True if `url` points to a loopback or private LAN WebSocket relay (`ws://127.0.0.1...`,
/// `ws://localhost...`, `ws://192.168...`, `ws://10...`, `ws://172.16-31...`, `ws://*.local...`).
pub fn is_local_or_lan_ws_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("ws://")
        .or_else(|| lower.strip_prefix("wss://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if matches!(host, "127.0.0.1" | "localhost" | "::1")
        || host.starts_with("127.")
        || host.ends_with(".local")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
    {
        return true;
    }
    if let Some(rem) = host.strip_prefix("172.") {
        if let Some(second) = rem.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }
    false
}

/// Convert `ws://host:port` / `wss://host` into `http://host:port` / `https://host`.
pub fn ws_to_http_base_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        Some(format!("http://{rest}"))
    } else {
        trimmed
            .strip_prefix("wss://")
            .map(|rest| format!("https://{rest}"))
    }
}

fn is_exact_default_cli_relays(relays: &[String]) -> bool {
    relays.len() == crate::util::DEFAULT_CLI_RELAYS.len()
        && relays
            .iter()
            .zip(crate::util::DEFAULT_CLI_RELAYS.iter())
            .all(|(a, b)| a.trim_end_matches('/').eq_ignore_ascii_case(b))
}

fn saved_local_relays_for_default_cli() -> Vec<String> {
    if std::env::var("NF_RELAYS").is_ok() || std::env::var("OW_RELAYS").is_ok() {
        return Vec::new();
    }
    let cfg_path = crate::pledge::default_config_path(None);
    crate::ui::load_saved_relays_from_path(&cfg_path)
        .unwrap_or_default()
        .into_iter()
        .filter(|u| is_local_or_lan_ws_url(u))
        .collect()
}

fn expand_with_saved_local_relays(relays: &[String]) -> Vec<String> {
    if !is_exact_default_cli_relays(relays) {
        return relays.to_vec();
    }
    let saved_local = saved_local_relays_for_default_cli();
    if saved_local.is_empty() {
        return relays.to_vec();
    }
    let mut out = Vec::with_capacity(saved_local.len() + relays.len());
    let mut seen = std::collections::HashSet::new();
    for r in saved_local.iter().chain(relays.iter()) {
        let clean = r.trim().trim_end_matches('/').to_string();
        if seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean);
        }
    }
    out
}

fn is_targeted_filter(filter: &Value) -> bool {
    let Some(obj) = filter.as_object() else {
        return false;
    };
    obj.contains_key("ids")
        || obj.contains_key("author")
        || obj.contains_key("authors")
        || obj.keys().any(|k| k.starts_with('#'))
}

fn raw_pool_query(relays: &[String], timeout_ms: u64, filter: &Value) -> Result<Vec<Event>, String> {
    let pool = nf_core::RelayPool::new(
        relays.to_vec(),
        Some(nf_core::RelayPoolOptions {
            timeout_ms: Some(timeout_ms),
        }),
    );
    pool.connect()?;
    let r = pool.query(filter);
    pool.close();
    r
}

impl RelayTransport for PoolTransport {
    fn query(&self, relays: &[String], timeout_ms: u64, filter: &Value) -> Result<Vec<Event>, String> {
        let effective = expand_with_saved_local_relays(relays);
        let (local_relays, remote_relays): (Vec<String>, Vec<String>) = effective
            .into_iter()
            .partition(|u| is_local_or_lan_ws_url(u));

        if local_relays.is_empty() {
            return raw_pool_query(&remote_relays, timeout_ms, filter);
        }
        if remote_relays.is_empty() {
            return raw_pool_query(&local_relays, timeout_ms, filter);
        }

        // Loopback/LAN-first lookup: avoid hitting public relays on local SQLite hits!
        let local_timeout = timeout_ms.min(2_000);
        let local_res = raw_pool_query(&local_relays, local_timeout, filter);
        let targeted = is_targeted_filter(filter);

        if let Ok(ref local_hits) = local_res {
            if (targeted && !local_hits.is_empty()) || local_hits.len() >= 100 {
                return Ok(local_hits.clone());
            }
        }

        let remote_res = raw_pool_query(&remote_relays, timeout_ms, filter);
        match (local_res, remote_res) {
            (Ok(local_hits), Ok(remote_hits)) => {
                // Local relay is online — opportunistically write-through cache targeted misses
                if targeted && local_hits.is_empty() && !remote_hits.is_empty() && remote_hits.len() <= 16 {
                    let pool = nf_core::RelayPool::new(
                        local_relays,
                        Some(nf_core::RelayPoolOptions {
                            timeout_ms: Some(1_500),
                        }),
                    );
                    if pool.connect().is_ok() {
                        for ev in &remote_hits {
                            let _ = pool.publish(ev);
                        }
                        pool.close();
                    }
                }
                if local_hits.is_empty() {
                    return Ok(remote_hits);
                }
                let mut seen = std::collections::HashSet::new();
                let mut merged = Vec::with_capacity(local_hits.len() + remote_hits.len());
                for ev in local_hits.into_iter().chain(remote_hits.into_iter()) {
                    if seen.insert(ev.id.clone()) {
                        merged.push(ev);
                    }
                }
                Ok(merged)
            }
            (Ok(local_hits), Err(_)) if !local_hits.is_empty() => Ok(local_hits),
            (_, remote_other) => remote_other,
        }
    }

    fn publish(&self, relays: &[String], timeout_ms: u64, event: &Event) -> Result<PublishJson, String> {
        let effective = expand_with_saved_local_relays(relays);
        let pool = nf_core::RelayPool::new(
            effective,
            Some(nf_core::RelayPoolOptions {
                timeout_ms: Some(timeout_ms),
            }),
        );
        pool.connect()?;
        let r = pool.publish(event).map(|p| PublishJson {
            accepted: p.accepted,
            accepted_by: p.accepted_by,
            rejected_by: p.rejected_by,
        });
        pool.close();
        r
    }

    fn allows_live_upstream(&self) -> bool {
        true
    }
}

/// Query kind-2003 events and parse them, dropping invalid/unsigned ones.
pub fn query_model_events(
    transport: &dyn RelayTransport,
    relays: &[String],
    filter_extra: Value,
    timeout_ms: u64,
) -> Result<Vec<nf_core::nip35::ParsedModelEvent>, String> {
    if relays.is_empty() {
        return Err("no relays configured (use --relay or --relays)".into());
    }
    let mut filter = serde_json::json!({"kinds": [2003]});
    if let Some(obj) = filter.as_object_mut() {
        if let Some(extra) = filter_extra.as_object() {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    let events = transport.query(relays, timeout_ms, &filter)?;
    let mut parsed: Vec<nf_core::nip35::ParsedModelEvent> = Vec::new();
    for ev in &events {
        if let Some(p) = nf_core::nip35::parse_model_event(ev) {
            parsed.push(p);
        }
    }
    Ok(parsed)
}