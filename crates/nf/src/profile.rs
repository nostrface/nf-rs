//! Nostr profile & payment configuration (`nf profile`) — configures a
//! publisher/seeder's Nostr identity (`kind:0`), Lightning Zaps (`lud16`),
//! and NKIP-0002 Monero Xaps (`kind:10133` NIP-A3 `["payto", "monero", "<addr>"]`
//! plus `kind:0` `"monero"`) in a single command.

use std::io::Write;
use std::path::PathBuf;

use nf_core::event::{finalize_event, pubkey_from_secret, Event, EventTemplate};
use serde_json::{json, Map, Value};

use crate::args::{flag, has_flag, relay_list, ParsedArgs};
use crate::bech32::{decode_secret_key, encode_npub};
use crate::claim::{load_or_create_publisher_key, resolve_publisher_key_path};
use crate::cli::{now_secs, Res};
use crate::relay::{PublishJson, RelayTransport};
use crate::util::{env_nsec, env_relays, write_json_pretty};

pub const PROFILE_KIND: u32 = 0;
pub const PAYTO_KIND: u32 = 10133;
pub const PURPLEPAGES_RELAY: &str = "wss://purplepag.es";
pub const GUARDIAN_CARD_BASE: &str = "https://nostrface.co/p/";

const MONERO_BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const QUERY_TIMEOUT_MS: u64 = 8_000;
const PUBLISH_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProfileUpdates {
    pub name: Option<String>,
    pub about: Option<String>,
    pub lud16: Option<String>,
    pub xmr: Option<String>,
    pub website: Option<String>,
    pub picture: Option<String>,
}

impl ProfileUpdates {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.about.is_none()
            && self.lud16.is_none()
            && self.xmr.is_none()
            && self.website.is_none()
            && self.picture.is_none()
    }
}

/// Validate Lightning Address (`lud16`) against
/// `^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`.
pub fn is_valid_lud16(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn keccak256(input: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const ROTC: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const PILN: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
    let rate = 136usize;
    let mut state = [0u64; 25];
    let pad_len = rate - (input.len() % rate);
    let mut padded = Vec::with_capacity(input.len() + pad_len);
    padded.extend_from_slice(input);
    padded.resize(input.len() + pad_len, 0u8);
    padded[input.len()] ^= 0x01;
    let last = padded.len() - 1;
    padded[last] ^= 0x80;

    for block in padded.chunks_exact(rate) {
        for i in 0..17 {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&block[i * 8..i * 8 + 8]);
            state[i] ^= u64::from_le_bytes(bytes);
        }
        for rc in RC {
            let mut bc = [0u64; 5];
            for x in 0..5 {
                bc[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let t = bc[(x + 4) % 5] ^ bc[(x + 1) % 5].rotate_left(1);
                for y in (0..25).step_by(5) {
                    state[y + x] ^= t;
                }
            }
            let mut t = state[1];
            for i in 0..24 {
                let j = PILN[i];
                let tmp = state[j];
                state[j] = t.rotate_left(ROTC[i]);
                t = tmp;
            }
            for y in (0..25).step_by(5) {
                let row = [state[y], state[y + 1], state[y + 2], state[y + 3], state[y + 4]];
                for x in 0..5 {
                    state[y + x] ^= (!row[(x + 1) % 5]) & row[(x + 2) % 5];
                }
            }
            state[0] ^= rc;
        }
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn decode_monero_base58(addr: &[u8]) -> Option<Vec<u8>> {
    const ENCODED_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let full_blocks = addr.len() / 11;
    let rem_chars = addr.len() % 11;
    let rem_bytes = ENCODED_SIZES.iter().position(|&c| c == rem_chars)?;
    let mut out = vec![0u8; full_blocks * 8 + rem_bytes];
    let mut out_pos = 0usize;

    let mut decode_block = |chunk: &[u8], byte_len: usize| -> Option<()> {
        let mut num: u128 = 0;
        for &ch in chunk {
            let digit = MONERO_BASE58.iter().position(|&b| b == ch)? as u128;
            num = num.checked_mul(58)?.checked_add(digit)?;
        }
        if byte_len < 16 && num >= (1u128 << (byte_len * 8)) {
            return None;
        }
        for i in (0..byte_len).rev() {
            out[out_pos + i] = (num & 0xff) as u8;
            num >>= 8;
        }
        out_pos += byte_len;
        Some(())
    };

    for b in 0..full_blocks {
        decode_block(&addr[b * 11..b * 11 + 11], 8)?;
    }
    if rem_chars > 0 {
        decode_block(&addr[full_blocks * 11..], rem_bytes)?;
    }
    Some(out)
}

/// Validate Monero mainnet address including Base58 block decoding, network
/// byte (18 standard, 42 subaddress, 19 integrated), and 4-byte Keccak-256 checksum.
pub fn is_valid_monero_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    let bytes = trimmed.as_bytes();
    let valid_shape = match bytes.len() {
        95 => matches!(bytes[0], b'4' | b'8'),
        106 => bytes[0] == b'4',
        _ => false,
    };
    if !valid_shape || !bytes.iter().all(|b| MONERO_BASE58.contains(b)) {
        return false;
    }
    let Some(decoded) = decode_monero_base58(bytes) else {
        return false;
    };
    let net_byte = decoded[0];
    let valid_net = (decoded.len() == 69 && (net_byte == 18 || net_byte == 42))
        || (decoded.len() == 77 && net_byte == 19);
    if !valid_net {
        return false;
    }
    let split = decoded.len() - 4;
    let hash = keccak256(&decoded[..split]);
    decoded[split..] == hash[..4]
}

/// Validate an HTTPS URL (`--website`, `--picture`).
pub fn is_valid_https_url(url: &str) -> bool {
    match url.strip_prefix("https://") {
        Some(rest) => {
            !rest.is_empty()
                && !url
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        }
        None => false,
    }
}

/// Resolve relays for `nf profile`:
/// - Explicit `--relay` / `--relays` if provided,
/// - Otherwise configured/default NostrFace relays plus `wss://purplepag.es`.
pub fn resolve_profile_relays(args: &ParsedArgs) -> Vec<String> {
    let explicit = relay_list(args);
    let raw = if !explicit.is_empty() {
        explicit
    } else {
        let mut defaults = env_relays();
        if !defaults.iter().any(|r| r == PURPLEPAGES_RELAY) {
            defaults.push(PURPLEPAGES_RELAY.to_string());
        }
        defaults
    };
    let mut deduped = Vec::with_capacity(raw.len());
    for r in raw {
        if !deduped.contains(&r) {
            deduped.push(r);
        }
    }
    deduped
}

/// Parse existing `kind:0` content JSON into a map and merge provided updates
/// while preserving all untouched keys.
pub fn merge_kind0_content(
    existing_content: Option<&str>,
    updates: &ProfileUpdates,
) -> Map<String, Value> {
    let mut map = existing_content
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();

    if let Some(ref name) = updates.name {
        map.insert("name".to_string(), json!(name));
    }
    if let Some(ref about) = updates.about {
        map.insert("about".to_string(), json!(about));
    }
    if let Some(ref lud16) = updates.lud16 {
        map.insert("lud16".to_string(), json!(lud16));
    }
    if let Some(ref xmr) = updates.xmr {
        map.insert("monero".to_string(), json!(xmr));
    }
    if let Some(ref website) = updates.website {
        map.insert("website".to_string(), json!(website));
    }
    if let Some(ref picture) = updates.picture {
        map.insert("picture".to_string(), json!(picture));
    }
    map
}

/// Construct canonical NIP-A3 `kind:10133` tags:
/// places `["payto", "monero", "<addr>"]` first and preserves any non-monero
/// tags (such as bitcoin/lightning `payto` tags) in their existing order.
pub fn build_kind10133_tags(
    existing_tags: Option<&[Vec<String>]>,
    xmr_addr: &str,
) -> Vec<Vec<String>> {
    let mut tags = vec![vec![
        "payto".to_string(),
        "monero".to_string(),
        xmr_addr.to_string(),
    ]];
    if let Some(prev) = existing_tags {
        for tag in prev {
            if tag.is_empty() {
                continue;
            }
            let is_monero_payto = tag.len() >= 2
                && tag[0] == "payto"
                && tag[1].eq_ignore_ascii_case("monero");
            if !is_monero_payto {
                tags.push(tag.clone());
            }
        }
    }
    tags
}

/// Extract the Monero address from a NIP-A3 `kind:10133` event if present.
pub fn extract_monero_from_kind10133(event: &Event) -> Option<String> {
    for tag in &event.tags {
        if tag.len() >= 3 && tag[0] == "payto" && tag[1].eq_ignore_ascii_case("monero") {
            let addr = tag[2].trim();
            if !addr.is_empty() {
                return Some(addr.to_string());
            }
        }
    }
    None
}

/// Select the newest replaceable event for `(pubkey_hex, kind)` per NIP-01
/// (highest `created_at`, tie-breaking by lowest event `id`).
fn newest_event<'a>(events: &'a [Event], pubkey_hex: &str, kind: u32) -> Option<&'a Event> {
    let mut best: Option<&'a Event> = None;
    for ev in events {
        if ev.pubkey != pubkey_hex || ev.kind != kind {
            continue;
        }
        let is_newer = match best {
            None => true,
            Some(cur) => {
                ev.created_at > cur.created_at
                    || (ev.created_at == cur.created_at && ev.id < cur.id)
            }
        };
        if is_newer {
            best = Some(ev);
        }
    }
    best
}

fn map_nonempty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn resolve_signing_key(args: &ParsedArgs) -> Res<([u8; 32], Option<PathBuf>, Option<bool>)> {
    let explicit_nsec = flag(args, "nsec")
        .or_else(env_nsec)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(raw) = explicit_nsec {
        let sk = decode_secret_key(&raw).map_err(|e| format!("profile: {e}"))?;
        return Ok((sk, None, None));
    }

    let key_path = resolve_publisher_key_path(flag(args, "key-file").as_deref())?;
    let (sk, created) = load_or_create_publisher_key(&key_path)?;
    Ok((sk, Some(key_path), Some(created)))
}

fn parse_and_validate_updates(args: &ParsedArgs) -> Res<ProfileUpdates> {
    let name = flag(args, "name").map(|s| s.trim().to_string());
    let about = flag(args, "about").map(|s| s.trim().to_string());

    let lud16 = match flag(args, "lud16") {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if !is_valid_lud16(&trimmed) {
                return Err(format!(
                    "profile: invalid --lud16 \"{trimmed}\" (expected user@domain.tld)"
                )
                .into());
            }
            Some(trimmed)
        }
        None => None,
    };

    let xmr = match flag(args, "xmr") {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if !is_valid_monero_address(&trimmed) {
                return Err(format!(
                    "profile: invalid --xmr \"{trimmed}\" (expected 95-char mainnet 4.../8... or 106-char integrated 4... base58 address)"
                )
                .into());
            }
            Some(trimmed)
        }
        None => None,
    };

    let website = match flag(args, "website") {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if !is_valid_https_url(&trimmed) {
                return Err(format!(
                    "profile: invalid --website \"{trimmed}\" (must start with https://)"
                )
                .into());
            }
            Some(trimmed)
        }
        None => None,
    };

    let picture = match flag(args, "picture") {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if !is_valid_https_url(&trimmed) {
                return Err(format!(
                    "profile: invalid --picture \"{trimmed}\" (must start with https://)"
                )
                .into());
            }
            Some(trimmed)
        }
        None => None,
    };

    Ok(ProfileUpdates {
        name,
        about,
        lud16,
        xmr,
        website,
        picture,
    })
}

fn collect_accepted_relays(
    kind0_pub: Option<&PublishJson>,
    kind10133_pub: Option<&PublishJson>,
) -> Vec<String> {
    let mut accepted = Vec::new();
    for p in [kind0_pub, kind10133_pub].into_iter().flatten() {
        for r in &p.accepted_by {
            if !accepted.contains(r) {
                accepted.push(r.clone());
            }
        }
    }
    accepted
}

pub fn run_profile(
    args: &ParsedArgs,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let updates = parse_and_validate_updates(args)?;
    let json_mode = has_flag(args, "json");
    let _show_flag = has_flag(args, "show");

    let (sk, key_path, key_created) = resolve_signing_key(args)?;
    let pubkey_hex = pubkey_from_secret(&sk);
    let npub = encode_npub(&pubkey_hex).map_err(|e| format!("profile: encode npub: {e}"))?;
    let guardian_card = format!("{GUARDIAN_CARD_BASE}{npub}");

    let relays = resolve_profile_relays(args);
    if relays.is_empty() {
        return Err("profile: no relays configured (use --relay or --relays)".into());
    }

    // Query existing kind:0 and kind:10133 events (non-fatal if offline or not found).
    let filter = json!({
        "kinds": [PROFILE_KIND, PAYTO_KIND],
        "authors": [pubkey_hex],
    });
    let (fetched, query_error) = match transport.query(&relays, QUERY_TIMEOUT_MS, &filter) {
        Ok(events) => (events, None),
        Err(err) => (Vec::new(), Some(err)),
    };

    let existing_kind0 = newest_event(&fetched, &pubkey_hex, PROFILE_KIND);
    let existing_kind10133 = newest_event(&fetched, &pubkey_hex, PAYTO_KIND);

    let mut kind0_published: Option<(Event, PublishJson)> = None;
    let mut kind10133_published: Option<(Event, PublishJson)> = None;

    let final_map = if !updates.is_empty() {
        let merged = merge_kind0_content(
            existing_kind0.map(|e| e.content.as_str()),
            &updates,
        );
        let now = now_secs();
        let kind0_created_at = existing_kind0
            .map(|e| now.max(e.created_at + 1))
            .unwrap_or(now);
        let kind0_content = serde_json::to_string(&Value::Object(merged.clone()))
            .map_err(|e| format!("profile: serialize kind:0 content: {e}"))?;
        let kind0_event = finalize_event(
            &EventTemplate {
                kind: PROFILE_KIND,
                created_at: kind0_created_at,
                tags: vec![],
                content: kind0_content,
            },
            &sk,
        );
        let kind0_pub = transport
            .publish(&relays, PUBLISH_TIMEOUT_MS, &kind0_event)
            .map_err(|e| format!("profile: publish kind:0 failed: {e}"))?;
        kind0_published = Some((kind0_event, kind0_pub));

        if let Some(ref xmr) = updates.xmr {
            let tags = build_kind10133_tags(
                existing_kind10133.map(|e| e.tags.as_slice()),
                xmr,
            );
            let kind10133_created_at = existing_kind10133
                .map(|e| now.max(e.created_at + 1))
                .unwrap_or(now);
            let kind10133_event = finalize_event(
                &EventTemplate {
                    kind: PAYTO_KIND,
                    created_at: kind10133_created_at,
                    tags,
                    content: String::new(),
                },
                &sk,
            );
            let kind10133_pub = transport
                .publish(&relays, PUBLISH_TIMEOUT_MS, &kind10133_event)
                .map_err(|e| format!("profile: publish kind:10133 failed: {e}"))?;
            kind10133_published = Some((kind10133_event, kind10133_pub));
        }

        merged
    } else {
        merge_kind0_content(
            existing_kind0.map(|e| e.content.as_str()),
            &ProfileUpdates::default(),
        )
    };

    let name = map_nonempty_str(&final_map, "name");
    let about = map_nonempty_str(&final_map, "about");
    let lud16 = map_nonempty_str(&final_map, "lud16");
    let website = map_nonempty_str(&final_map, "website");
    let picture = map_nonempty_str(&final_map, "picture");
    let xmr = if let Some(ref updated_xmr) = updates.xmr {
        Some(updated_xmr.clone())
    } else {
        existing_kind10133
            .and_then(extract_monero_from_kind10133)
            .or_else(|| map_nonempty_str(&final_map, "monero"))
    };

    let relays_accepted = collect_accepted_relays(
        kind0_published.as_ref().map(|(_, p)| p),
        kind10133_published.as_ref().map(|(_, p)| p),
    );

    let mode = if updates.is_empty() { "show" } else { "update" };

    if json_mode {
        let mut payload = json!({
            "ok": true,
            "mode": mode,
            "npub": npub,
            "pubkey_hex": pubkey_hex,
            "name": name,
            "about": about,
            "lud16": lud16,
            "xmr": xmr,
            "website": website,
            "picture": picture,
            "relays": relays,
            "relays_accepted": relays_accepted,
            "guardian_card": guardian_card,
        });
        if let Some(ref kp) = key_path {
            payload["key_path"] = json!(kp.display().to_string());
        }
        if let Some(created) = key_created {
            payload["key_created"] = json!(created);
        }
        if let Some(ref err) = query_error {
            payload["query_warning"] = json!(err);
        }
        if let Some((ref ev, ref pub_res)) = kind0_published {
            payload["kind0"] = json!({
                "id": ev.id,
                "created_at": ev.created_at,
                "accepted": pub_res.accepted,
                "accepted_by": pub_res.accepted_by,
                "rejected_by": pub_res.rejected_by,
            });
        }
        if let Some((ref ev, ref pub_res)) = kind10133_published {
            payload["kind10133"] = json!({
                "id": ev.id,
                "created_at": ev.created_at,
                "accepted": pub_res.accepted,
                "accepted_by": pub_res.accepted_by,
                "rejected_by": pub_res.rejected_by,
            });
        }
        write_json_pretty(out, &payload);
        return Ok(0);
    }

    let header = if mode == "update" {
        "NostrFace Profile (updated)"
    } else {
        "NostrFace Profile"
    };
    let _ = writeln!(out, "{header}");
    let _ = writeln!(out, "  npub:            {npub}");
    let _ = writeln!(
        out,
        "  name:            {}",
        name.as_deref().unwrap_or("(not set)")
    );
    if let Some(ref a) = about {
        let _ = writeln!(out, "  about:           {a}");
    }
    let _ = writeln!(
        out,
        "  lud16:           {}",
        lud16.as_deref().unwrap_or("(not set)")
    );
    let _ = writeln!(
        out,
        "  xmr:             {}",
        xmr.as_deref().unwrap_or("(not set)")
    );
    if let Some(ref w) = website {
        let _ = writeln!(out, "  website:         {w}");
    }
    if let Some(ref p) = picture {
        let _ = writeln!(out, "  picture:         {p}");
    }
    if mode == "update" {
        let accepted_list = if relays_accepted.is_empty() {
            "none".to_string()
        } else {
            relays_accepted.join(", ")
        };
        let _ = writeln!(
            out,
            "  relays_accepted: {}/{} ({})",
            relays_accepted.len(),
            relays.len(),
            accepted_list
        );
    } else {
        let _ = writeln!(out, "  relays_accepted: (read-only)");
    }
    if let (Some(kp), Some(true)) = (&key_path, key_created) {
        let _ = writeln!(out, "  key_file:        {} (created)", kp.display());
    }
    if let Some(ref err) = query_error {
        let _ = writeln!(out, "  relay_note:      {err}");
    }
    let _ = writeln!(out, "  Guardian Card:   {guardian_card}");

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse_args;
    use nf_core::event::verify_event;
    use std::cell::RefCell;

    const VALID_SUBADDR_95: &str =
        "89BX1B9o17G1FD2SGD4U184YP6E22dtSvMjUnDrq9mDwaiqHd8egJKhXdcXuek2N6fCr4k7NsWdD5jFnGmY1G783UbPE1ou";

    struct RecordingTransport {
        events: Vec<Event>,
        query_err: Option<String>,
        published: RefCell<Vec<Event>>,
        accepted_relays: Vec<String>,
    }

    impl RecordingTransport {
        fn with_events(events: Vec<Event>, accepted_relays: Vec<String>) -> Self {
            Self {
                events,
                query_err: None,
                published: RefCell::new(Vec::new()),
                accepted_relays,
            }
        }

        fn offline() -> Self {
            Self {
                events: Vec::new(),
                query_err: Some("relay offline".to_string()),
                published: RefCell::new(Vec::new()),
                accepted_relays: vec!["wss://relay.nostrface.co".to_string()],
            }
        }
    }

    impl RelayTransport for RecordingTransport {
        fn query(
            &self,
            _relays: &[String],
            _timeout_ms: u64,
            _filter: &Value,
        ) -> Result<Vec<Event>, String> {
            if let Some(ref err) = self.query_err {
                return Err(err.clone());
            }
            Ok(self.events.clone())
        }

        fn publish(
            &self,
            relays: &[String],
            _timeout_ms: u64,
            event: &Event,
        ) -> Result<PublishJson, String> {
            self.published.borrow_mut().push(event.clone());
            let accepted_by: Vec<String> = relays
                .iter()
                .filter(|r| self.accepted_relays.contains(r))
                .cloned()
                .collect();
            let rejected_by: Vec<String> = relays
                .iter()
                .filter(|r| !self.accepted_relays.contains(r))
                .cloned()
                .collect();
            Ok(PublishJson {
                accepted: !accepted_by.is_empty(),
                accepted_by,
                rejected_by,
            })
        }
    }

    #[test]
    fn validates_lud16_addresses() {
        assert!(is_valid_lud16("satoshi@nostrface.co"));
        assert!(is_valid_lud16("alice.bob_1+tag-2@sub.getalby.com"));
        assert!(is_valid_lud16("A_B@a-b.io"));

        assert!(!is_valid_lud16(""));
        assert!(!is_valid_lud16("not-an-email"));
        assert!(!is_valid_lud16("@example.com"));
        assert!(!is_valid_lud16("alice@"));
        assert!(!is_valid_lud16("alice@localhost"));
        assert!(!is_valid_lud16("alice@example.c"));
        assert!(!is_valid_lud16("alice@example.12"));
        assert!(!is_valid_lud16("alice@exa mple.com"));
        assert!(!is_valid_lud16("alice@foo@bar.com"));
        assert!(!is_valid_lud16("alice@.com"));
        assert!(!is_valid_lud16("alice@example."));
    }

    #[test]
    fn validates_monero_mainnet_addresses() {
        assert_eq!(VALID_SUBADDR_95.len(), 95);
        assert!(is_valid_monero_address(VALID_SUBADDR_95));

        let standard_95 = "43inkCWJ83EAmHxX8AxdozHUs8J3p9VnLQCSJ4rwHWtkWv1TLuRsscpddYRdxcioic1MtiqRqdP8x85TtcMWHtuiAGgCKKu";
        assert!(is_valid_monero_address(standard_95));

        let integrated_106 = "4DTfjsYiHyFAw2qWoDNok1Hec1HirZfiMQNBB4XyhgpmX5kLLaUJ3YqddadcpqeNP71Xdbq6t3Z4y8FCmc2Yi4qjExmwNxBtvp5EvFVSon";
        assert!(is_valid_monero_address(integrated_106));

        // Corrupted checksum (valid length & Base58 alphabet, wrong Keccak-256 tail)
        let bad_checksum = format!("{}v", &standard_95[..94]);
        assert!(!is_valid_monero_address(&bad_checksum));

        // Invalid prefix (stagenet/testnet/etc.)
        let wrong_prefix_95 = format!("5{}", "A".repeat(94));
        assert!(!is_valid_monero_address(&wrong_prefix_95));
        let subaddr_106 = format!("8{}", "A".repeat(105));
        assert!(!is_valid_monero_address(&subaddr_106));

        // Invalid lengths
        assert!(!is_valid_monero_address(&format!("4{}", "A".repeat(93))));
        assert!(!is_valid_monero_address(&format!("4{}", "A".repeat(95))));
        assert!(!is_valid_monero_address(&format!("4{}", "A".repeat(104))));

        // Invalid Base58 characters (0, O, I, l)
        assert!(!is_valid_monero_address(&format!("4{}0", "A".repeat(93))));
        assert!(!is_valid_monero_address(&format!("4{}O", "A".repeat(93))));
        assert!(!is_valid_monero_address(&format!("4{}I", "A".repeat(93))));
        assert!(!is_valid_monero_address(&format!("4{}l", "A".repeat(93))));
    }

    #[test]
    fn kind0_merge_preserves_untouched_fields() {
        let existing = r#"{
            "name": "OldLab",
            "nip05": "lab@nostrface.co",
            "banner": "https://cdn.example.com/banner.png",
            "custom_meta": { "gpu": "8xH100" },
            "lud16": "old@getalby.com"
        }"#;
        let updates = ProfileUpdates {
            name: Some("NewLab".to_string()),
            lud16: Some("new@nostrface.co".to_string()),
            xmr: Some(VALID_SUBADDR_95.to_string()),
            ..Default::default()
        };

        let merged = merge_kind0_content(Some(existing), &updates);
        assert_eq!(merged.get("name").and_then(|v| v.as_str()), Some("NewLab"));
        assert_eq!(
            merged.get("lud16").and_then(|v| v.as_str()),
            Some("new@nostrface.co")
        );
        assert_eq!(
            merged.get("monero").and_then(|v| v.as_str()),
            Some(VALID_SUBADDR_95)
        );
        // Untouched keys preserved intact
        assert_eq!(
            merged.get("nip05").and_then(|v| v.as_str()),
            Some("lab@nostrface.co")
        );
        assert_eq!(
            merged.get("banner").and_then(|v| v.as_str()),
            Some("https://cdn.example.com/banner.png")
        );
        assert_eq!(merged["custom_meta"]["gpu"], "8xH100");
    }

    #[test]
    fn kind10133_nip_a3_tags_place_monero_first_and_preserve_others() {
        let existing = vec![
            vec!["payto".to_string(), "bitcoin".to_string(), "bc1qexample".to_string()],
            vec!["payto".to_string(), "monero".to_string(), format!("4{}", "A".repeat(94))],
            vec!["payto".to_string(), "lightning".to_string(), "lab@getalby.com".to_string()],
            vec!["payto".to_string(), "MONERO".to_string(), format!("8{}", "B".repeat(94))],
        ];
        let tags = build_kind10133_tags(Some(&existing), VALID_SUBADDR_95);
        assert_eq!(
            tags,
            vec![
                vec!["payto".to_string(), "monero".to_string(), VALID_SUBADDR_95.to_string()],
                vec!["payto".to_string(), "bitcoin".to_string(), "bc1qexample".to_string()],
                vec!["payto".to_string(), "lightning".to_string(), "lab@getalby.com".to_string()],
            ]
        );

        let fresh = build_kind10133_tags(None, VALID_SUBADDR_95);
        assert_eq!(
            fresh,
            vec![vec![
                "payto".to_string(),
                "monero".to_string(),
                VALID_SUBADDR_95.to_string(),
            ]]
        );
    }

    #[test]
    fn end_to_end_profile_publishes_kind0_and_kind10133_and_shows_summary() {
        let sk = [0x22u8; 32];
        let nsec = crate::bech32::encode_nsec(&sk);
        let pk_hex = pubkey_from_secret(&sk);
        let npub = encode_npub(&pk_hex).unwrap();

        let existing_kind0 = finalize_event(
            &EventTemplate {
                kind: 0,
                created_at: 1_700_000_000,
                tags: vec![],
                content: r#"{"name":"Before","nip05":"keep@me.org"}"#.to_string(),
            },
            &sk,
        );
        let existing_kind10133 = finalize_event(
            &EventTemplate {
                kind: 10133,
                created_at: 1_700_000_000,
                tags: vec![vec![
                    "payto".to_string(),
                    "bitcoin".to_string(),
                    "bc1qkeep".to_string(),
                ]],
                content: String::new(),
            },
            &sk,
        );

        let transport = RecordingTransport::with_events(
            vec![existing_kind0, existing_kind10133],
            vec!["wss://relay.nostrface.co".to_string()],
        );

        let argv = vec![
            "--nsec".to_string(),
            nsec,
            "--name".to_string(),
            "Ripley Lab".to_string(),
            "--lud16".to_string(),
            "ripley@nostrface.co".to_string(),
            "--xmr".to_string(),
            VALID_SUBADDR_95.to_string(),
            "--website".to_string(),
            "https://nostrface.co".to_string(),
            "--relays".to_string(),
            "wss://relay.nostrface.co,wss://purplepag.es".to_string(),
            "--json".to_string(),
        ];
        let parsed = parse_args(&argv);
        let mut out = Vec::new();
        let code = run_profile(&parsed, &transport, &mut out).expect("run_profile");
        assert_eq!(code, 0);

        let v: Value = serde_json::from_slice(&out).expect("json output");
        assert_eq!(v["ok"], true);
        assert_eq!(v["mode"], "update");
        assert_eq!(v["npub"], npub);
        assert_eq!(v["name"], "Ripley Lab");
        assert_eq!(v["lud16"], "ripley@nostrface.co");
        assert_eq!(v["xmr"], VALID_SUBADDR_95);
        assert_eq!(v["relays_accepted"], json!(["wss://relay.nostrface.co"]));
        assert_eq!(v["guardian_card"], format!("https://nostrface.co/p/{npub}"));

        let published = transport.published.borrow();
        assert_eq!(published.len(), 2);
        assert_eq!(published[0].kind, 0);
        assert!(verify_event(&published[0]));
        let k0_json: Value = serde_json::from_str(&published[0].content).unwrap();
        assert_eq!(k0_json["name"], "Ripley Lab");
        assert_eq!(k0_json["nip05"], "keep@me.org");
        assert_eq!(k0_json["lud16"], "ripley@nostrface.co");
        assert_eq!(k0_json["monero"], VALID_SUBADDR_95);
        assert_eq!(k0_json["website"], "https://nostrface.co");

        assert_eq!(published[1].kind, 10133);
        assert!(verify_event(&published[1]));
        assert_eq!(published[1].content, "");
        assert_eq!(
            published[1].tags,
            vec![
                vec!["payto".to_string(), "monero".to_string(), VALID_SUBADDR_95.to_string()],
                vec!["payto".to_string(), "bitcoin".to_string(), "bc1qkeep".to_string()],
            ]
        );
    }

    #[test]
    fn show_mode_works_offline_and_creates_publisher_key() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nf-profile-test-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("publisher.key");

        let transport = RecordingTransport::offline();
        let argv = vec![
            "--key-file".to_string(),
            key_path.display().to_string(),
            "--relays".to_string(),
            "wss://relay.nostrface.co".to_string(),
        ];
        let parsed = parse_args(&argv);
        let mut out = Vec::new();
        let code = run_profile(&parsed, &transport, &mut out).expect("show offline");
        assert_eq!(code, 0);
        assert!(transport.published.borrow().is_empty());

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("NostrFace Profile"));
        assert!(text.contains("npub1"));
        assert!(text.contains("https://nostrface.co/p/npub1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_relays_include_purplepages_and_help_fits_width() {
        let parsed = parse_args(&[]);
        let relays = resolve_profile_relays(&parsed);
        assert!(relays.iter().any(|r| r == PURPLEPAGES_RELAY));

        let help = crate::usage::command_help("profile").expect("profile help");
        assert!(help.contains("Usage:"));
        assert!(help.contains("Examples:"));
        for line in help.lines() {
            assert!(
                line.chars().count() <= 78,
                "profile help line exceeds 78 cols ({}): {line}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn rejects_invalid_https_urls() {
        assert!(is_valid_https_url("https://nostrface.co"));
        assert!(is_valid_https_url("https://cdn.nostrface.co/a.png"));
        assert!(!is_valid_https_url("http://nostrface.co"));
        assert!(!is_valid_https_url("https://"));
        assert!(!is_valid_https_url("https://bad url.com"));
        assert!(!is_valid_https_url("ftp://nostrface.co"));
    }
}
