//! Magnet URI build/parse (dependency-free), Rust parity of
//! `packages/core/src/magnet-uri.ts`. Hybrid torrents carry two exact topics:
//! `xt=urn:btih:<v1 sha1 hex>` and `xt=urn:btmh:1220<v2 sha256 hex>`
//! (BEP-9 + BEP-52 multihash form).

/// multihash prefix for sha2-256 (code 0x12) with a 32-byte digest (0x20)
pub const BTMH_SHA256_PREFIX: &str = "1220";

#[derive(Debug, Default, Clone)]
pub struct MagnetOptions {
    /// v1 infohash (40 hex). At least one of v1/v2 is required.
    pub info_hash_hex: Option<String>,
    /// v2 infohash (64 hex sha-256, without the 1220 multihash prefix)
    pub info_hash_v2_hex: Option<String>,
    pub name: Option<String>,
    pub trackers: Vec<String>,
    /// BEP-19 web seeds (one `ws=` per seed)
    pub web_seeds: Vec<String>,
    /// exact total length (xl)
    pub length: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct ParsedMagnet {
    pub info_hash_hex: Option<String>,
    pub info_hash_v2_hex: Option<String>,
    pub name: Option<String>,
    pub trackers: Vec<String>,
    pub web_seeds: Vec<String>,
    pub length: Option<u64>,
}

fn is_hex_len(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn create_magnet(options: &MagnetOptions) -> Result<String, String> {
    let v1 = options.info_hash_hex.as_deref().map(str::to_lowercase);
    let v2 = options.info_hash_v2_hex.as_deref().map(str::to_lowercase);
    if v1.is_none() && v2.is_none() {
        return Err("createMagnet: invalid v1 infohash (none given)".into());
    }
    if let Some(h) = &v1 {
        if !is_hex_len(h, 40) {
            return Err(format!("createMagnet: invalid v1 infohash \"{}\"", options.info_hash_hex.as_deref().unwrap_or("")));
        }
    }
    if let Some(h) = &v2 {
        if !is_hex_len(h, 64) {
            return Err(format!("createMagnet: invalid v2 infohash \"{}\"", options.info_hash_v2_hex.as_deref().unwrap_or("")));
        }
    }
    // Build the query string manually: percent-encoding of the colons of
    // `urn:btih:` is avoided; conventional magnet URIs keep them raw.
    let mut parts: Vec<String> = Vec::new();
    if let Some(h) = &v1 {
        parts.push(format!("xt=urn:btih:{h}"));
    }
    if let Some(h) = &v2 {
        parts.push(format!("xt=urn:btmh:{BTMH_SHA256_PREFIX}{h}"));
    }
    if let Some(n) = &options.name {
        parts.push(format!("dn={}", percent_encode(n)));
    }
    for tr in &options.trackers {
        parts.push(format!("tr={}", percent_encode(tr)));
    }
    for ws in &options.web_seeds {
        parts.push(format!("ws={}", percent_encode(ws)));
    }
    if let Some(l) = options.length {
        parts.push(format!("xl={l}"));
    }
    Ok(format!("magnet:?{}", parts.join("&")))
}

pub fn parse_magnet(uri: &str) -> Result<ParsedMagnet, String> {
    let prefix = "magnet:?";
    let Some(query) = uri.strip_prefix(prefix) else {
        return Err("parseMagnet: not a magnet URI".into());
    };
    let params = parse_query(query);
    let xts: Vec<&str> = params.iter().filter(|(k, _)| k == "xt").map(|(_, v)| v.as_str()).collect();
    if xts.is_empty() {
        return Err("parseMagnet: missing xt".into());
    }

    let mut info_hash_hex: Option<String> = None;
    let mut info_hash_v2_hex: Option<String> = None;
    for xt in &xts {
        if let Some(hex) = xt.strip_prefix("urn:btih:") {
            if !is_hex_len(hex, 40) {
                return Err("parseMagnet: invalid infohash (expected 40 hex chars)".into());
            }
            if info_hash_hex.is_none() {
                info_hash_hex = Some(hex.to_lowercase());
            }
        } else if let Some(mh) = xt.strip_prefix("urn:btmh:") {
            let mh = mh.to_lowercase();
            if !mh.starts_with(BTMH_SHA256_PREFIX) || !is_hex_len(&mh[4..], 64) {
                return Err("parseMagnet: invalid v2 infohash (expected urn:btmh:1220<64 hex>)".into());
            }
            if info_hash_v2_hex.is_none() {
                info_hash_v2_hex = Some(mh[4..].to_string());
            }
        }
    }
    if info_hash_hex.is_none() && info_hash_v2_hex.is_none() {
        return Err(format!(
            "parseMagnet: unsupported xt \"{}\" (expected urn:btih or urn:btmh)",
            xts[0]
        ));
    }

    // `ws`: one per seed (standard), or the legacy comma-joined single value.
    let mut web_seeds: Vec<String> = Vec::new();
    for (_, raw) in params.iter().filter(|(k, _)| k == "ws") {
        let pieces: Vec<&str> = raw.split(',').collect();
        let legacy_joined = pieces.len() > 1 && pieces.iter().all(|p| is_scheme_url(p));
        for p in if legacy_joined { pieces } else { vec![raw.as_str()] } {
            if !p.is_empty() {
                web_seeds.push(p.to_string());
            }
        }
    }

    let xl = params.iter().find(|(k, _)| k == "xl").map(|(_, v)| v.as_str());
    let out = ParsedMagnet {
        name: params.iter().find(|(k, _)| k == "dn").map(|(_, v)| v.clone()),
        trackers: params.iter().filter(|(k, _)| k == "tr").map(|(_, v)| v.clone()).collect(),
        web_seeds,
        length: xl.and_then(|v| v.parse::<u64>().ok()),
        info_hash_hex,
        info_hash_v2_hex,
    };
    Ok(out)
}

/// `[a-z][a-z0-9+.-]*://` — matches JS `/^[a-z][a-z0-9+.-]*:\/\//i`.
fn is_scheme_url(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'+' | b'.' | b'-')) {
        i += 1;
    }
    s[i..].starts_with("://")
}

/// URLSearchParams-style query parsing: split on `&`, then first `=`;
/// percent-decode with `+` → space.
fn parse_query(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for segment in query.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (k, v) = match segment.split_once('=') {
            Some((k, v)) => (k, v),
            None => (segment, ""),
        };
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

/// JS `encodeURIComponent`: percent-encode everything except the unreserved
/// set `A-Za-z0-9-_.!~*'()`.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Percent-decode (with `+` → space), UTF-8 lossy like URLSearchParams.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_xt_roundtrip() {
        let v1 = "a".repeat(40);
        let v2 = "b".repeat(64);
        let m = create_magnet(&MagnetOptions {
            info_hash_hex: Some(v1.clone()),
            info_hash_v2_hex: Some(v2.clone()),
            name: Some("n".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(m.contains(&format!("xt=urn:btih:{v1}")));
        assert!(m.contains(&format!("xt=urn:btmh:1220{v2}")));
        let p = parse_magnet(&m).unwrap();
        assert_eq!(p.info_hash_hex.as_deref(), Some(v1.as_str()));
        assert_eq!(p.info_hash_v2_hex.as_deref(), Some(v2.as_str()));
    }

    #[test]
    fn legacy_comma_joined_ws() {
        let v1 = "a".repeat(40);
        let p = parse_magnet(&format!("magnet:?xt=urn:btih:{v1}&ws=http%3A%2F%2Fa%2Fx,http%3A%2F%2Fb%2Fy")).unwrap();
        assert_eq!(p.web_seeds, vec!["http://a/x".to_string(), "http://b/y".to_string()]);
    }
}