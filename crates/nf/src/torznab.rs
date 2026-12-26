//! `nf torznab` — parity of apps/cli/src/torznab.ts (Newznab category 2000).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use serde_json::{json, Value};

use crate::cli::Res;
use crate::relay::{query_model_events, RelayTransport};
use crate::util::write_json_pretty;

pub const TORZNAB_CATEGORY: u32 = 2000;

#[derive(Clone)]
pub struct TorznabItem {
    pub title: String,
    pub model_id: String,
    pub magnet: String,
    pub info_hash: String,
    pub size: u64,
    pub pubdate: String,
    pub categories: Vec<String>,
    pub license: Option<String>,
    pub sha256: Option<String>,
}

pub fn event_to_torznab_item(parsed: &nf_core::nip35::ParsedModelEvent) -> TorznabItem {
    let magnet = crate::search::parsed_event_json(parsed)
        .get("magnet")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    TorznabItem {
        title: parsed.title.clone(),
        model_id: parsed.model_id.clone(),
        magnet,
        info_hash: parsed.info_hash_hex.clone(),
        size: parsed.total_size,
        pubdate: rfc822(parsed.event.created_at),
        categories: parsed.categories.clone(),
        license: parsed.license.clone(),
        sha256: parsed.files.iter().find_map(|f| f.sha256.clone()),
    }
}

pub fn build_caps_xml() -> String {
    [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<caps>",
        "<server title=\"NostrFace\" version=\"0.2\" url=\"/\" encodewidth=\"100\" />",
        "<limits max=\"100\" />",
        "<searching>",
        "<search available=\"yes\" supportedParams=\"q\" />",
        "<tv-search available=\"yes\" supportedParams=\"q\" />",
        "<movie-search available=\"no\" supportedParams=\"\" />",
        "<audio-search available=\"no\" supportedParams=\"\" />",
        "</searching>",
        "<categories>",
        &format!(
            "<category id=\"{TORZNAB_CATEGORY}\" name=\"AI Models\">AI model publications (NIP-35 kind 2003)</category>"
        ),
        "</categories>",
        "</caps>",
    ]
    .join("\n")
}

pub fn build_search_xml(items: &[TorznabItem]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for it in items {
        let mut pairs: Vec<(&str, String)> = vec![
            ("infohash", it.info_hash.clone()),
            ("modelId", it.model_id.clone()),
        ];
        if let Some(l) = &it.license {
            pairs.push(("license", l.clone()));
        }
        if let Some(s) = &it.sha256 {
            pairs.push(("sha256", s.clone()));
        }
        let mut attrs: Vec<String> = Vec::with_capacity(pairs.len() * 2);
        for (k, v) in pairs {
            let esc = xml_escape(&v);
            attrs.push(format!("      <torznab:attr name=\"{k}\" value=\"{esc}\" />"));
            attrs.push(format!("      <attr name=\"{k}\">{esc}</attr>"));
        }
        lines.push(format!(
            "    <item>\n      <title>{}</title>\n      <guid isPermaLink=\"false\">{}</guid>\n      <link>{}</link>\n      <comments>{}</comments>\n      <pubDate>{}</pubDate>\n      <size>{}</size>\n      <enclosure url=\"{}\" length=\"{}\" type=\"application/x-bittorrent\" />\n      <category xbtid=\"{}\" name=\"AI Models\" />\n{}\n    </item>",
            xml_escape(&it.title),
            xml_escape(&it.magnet),
            xml_escape(&it.magnet),
            xml_escape(&it.magnet),
            it.pubdate,
            it.size,
            xml_escape(&it.magnet),
            it.size,
            TORZNAB_CATEGORY,
            attrs.join("\n"),
        ));
    }
    let mut out = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        "<rss version=\"2.0\" xmlns:torznab=\"http://torznab.com/schemas/2015/feed\" xmlns:attr=\"http://www.newznab.com/DTD/2010/feeds/attributes/\">".to_string(),
        "  <channel>".to_string(),
        "    <title>NostrFace</title>".to_string(),
        "    <description>Nostr-native open-weight model index (NIP-35 kind 2003)</description>".to_string(),
    ];
    out.extend(lines);
    out.push("  </channel>".to_string());
    out.push("</rss>".to_string());
    out.join("\n")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// RFC 822 / JS `Date.toUTCString()` format.
pub fn rfc822(unix_secs: i64) -> String {
    // days since epoch for a civil date
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    let weekday = ((days + 4) % 7) as usize;
    let names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        names[weekday], d, months[(m - 1) as usize], y, hour, min, sec
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

pub fn filter_items(items: &[TorznabItem], query: &str) -> Vec<TorznabItem> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|s| s.to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return items.to_vec();
    }
    items
        .iter()
        .filter(|it| {
            let hay = format!("{} {}", it.title.to_lowercase(), it.model_id.to_lowercase());
            tokens.iter().all(|tok| hay.contains(tok))
        })
        .cloned()
        .collect()
}

pub fn run_torznab(
    host: &str,
    port: u16,
    relays: &[String],
    json_mode: bool,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    // torznab.ts startup line: {ok:true, torznab:<url>, relays, json, note}
    let url = format!("http://{host}:{port}/api");
    let _ = write_json_pretty(
        out,
        &json!({
            "ok": true,
            "torznab": url,
            "relays": relays,
            "json": json_mode,
            "note": "Ctrl-C to stop",
        }),
    );
    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("torznab listen {addr}: {e}"))?;
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = handle_connection(stream, relays, json_mode, transport);
            }
            Err(_) => break,
        }
    }
    Ok(0)
}

/// Pure request handler (offline-testable): returns (body, status).
/// Mirrors torznab.ts: non-/api path → 404 "not found; try /api?t=caps";
/// unknown t → 400 "unsupported t=\"<t>\" (use caps|search|tvsearch)";
/// missing q on search → returns all items (q="").
pub fn handle_api_request(
    path: &str,
    json_mode: bool,
    items: &[TorznabItem],
) -> (String, u16) {
    handle_api_request_with(path, json_mode, || Ok(items.to_vec()))
}

/// Loader-injectable variant: relay-fetch failure on search/tvsearch →
/// 502 {ok:false,error} in JSON mode, or 200 with an empty RSS feed in XML
/// mode (torznab.ts:206-215).
pub fn handle_api_request_with(
    path: &str,
    json_mode: bool,
    load: impl FnOnce() -> Result<Vec<TorznabItem>, String>,
) -> (String, u16) {
    let (pathname, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    if pathname != "/api" && pathname != "/api/torznab" {
        return (
            serde_json::to_string(&json!({
                "ok": false,
                "error": "not found; try /api?t=caps",
            }))
            .unwrap(),
            404,
        );
    }
    let params: std::collections::HashMap<String, String> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), url_decode(v))))
        .collect();
    let t = params.get("t").cloned().unwrap_or_default();
    let q = params.get("q").cloned().unwrap_or_default();
    match t.as_str() {
        "caps" => {
            if json_mode {
                (
                    serde_json::to_string(&json!({
                        "ok": true,
                        "caps": {"category": TORZNAB_CATEGORY, "search": ["q"], "tvsearch": ["q"]}
                    }))
                    .unwrap(),
                    200,
                )
            } else {
                (build_caps_xml(), 200)
            }
        }
        "search" | "tvsearch" => {
            let items: Vec<TorznabItem> = match load() {
                Ok(v) => v,
                Err(msg) => {
                    if json_mode {
                        return (
                            serde_json::to_string(&json!({"ok": false, "error": msg})).unwrap(),
                            502,
                        );
                    }
                    return (build_search_xml(&[]), 200);
                }
            };
            let filtered = filter_items(&items, &q);
            let items: Vec<TorznabItem> = filtered.into_iter().take(100).collect();
            if json_mode {
                let results: Vec<Value> = items
                    .iter()
                    .map(|it| {
                        json!({
                            "title": it.title,
                            "modelId": it.model_id,
                            "magnet": it.magnet,
                            "infoHash": it.info_hash,
                            "size": it.size,
                            "pubdate": it.pubdate,
                            "categories": it.categories,
                            "license": it.license,
                            "sha256": it.sha256,
                        })
                    })
                    .collect();
                (
                    serde_json::to_string_pretty(&json!({
                        "ok": true, "t": t, "q": q, "count": results.len(), "results": results
                    }))
                    .unwrap(),
                    200,
                )
            } else {
                (build_search_xml(&items), 200)
            }
        }
        _ => (
            serde_json::to_string(&json!({
                "ok": false,
                "error": format!("unsupported t=\"{t}\" (use caps|search|tvsearch)")
            }))
            .unwrap(),
            400,
        ),
    }
}

fn handle_connection(
    mut stream: TcpStream,
    relays: &[String],
    json_mode: bool,
    transport: &dyn RelayTransport,
) -> std::io::Result<()> {
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    if let Ok(n) = stream.read(&mut buf) {
        req.extend_from_slice(&buf[..n]);
    }
    let req_str = String::from_utf8_lossy(&req);
    let first_line = req_str.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    // Load catalog items per request via the loader (torznab.ts:203-215):
    // a relay fetch error on search/tvsearch yields 502 (JSON) or empty RSS (XML).
    let (body, status) = handle_api_request_with(&path, json_mode, || {
        query_model_events(transport, relays, json!({}), 30_000)
            .map_err(|e| format!("relay fetch error: {e}"))
            .map(|events| events.iter().map(event_to_torznab_item).collect())
    });
    let content_type = if json_mode {
        "application/json"
    } else if body.starts_with("<?xml") {
        "application/xml"
    } else {
        "application/json"
    };
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "OK",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    Ok(())
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v as char);
                    i += 3;
                    continue;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            b'+' => {
                out.push(' ');
                i += 1;
            }
            _ => {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
    }
    out
}