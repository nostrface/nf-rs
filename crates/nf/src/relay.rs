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

/// Default transport: real WebSocket relay pool via nf-core.
pub struct PoolTransport;

impl RelayTransport for PoolTransport {
    fn query(&self, relays: &[String], timeout_ms: u64, filter: &Value) -> Result<Vec<Event>, String> {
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

    fn publish(&self, relays: &[String], timeout_ms: u64, event: &Event) -> Result<PublishJson, String> {
        let pool = nf_core::RelayPool::new(
            relays.to_vec(),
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