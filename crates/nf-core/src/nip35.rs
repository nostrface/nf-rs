//! NIP-35 (kind 2003) model/dataset publish events for OpenWeights.
//!
//! Rust parity of `packages/core/src/nip35.ts`. Tag layout:
//!   ["title", title], ["t", title] (legacy), ["d", modelId],
//!   ["x", infoHashHex], ["i", "btmh:1220<v2hex>"]?, ["type", model|dataset],
//!   ["revision", sha]?, ["upstream", url]?, ["format", fmt]*,
//!   ["size", totalBytes]?, ["tracker", url]*, ["license", l]?,
//!   ["architecture", a]?, ["quantization", q]?, ["params", p]?,
//!   ["file", name, size, piecesRoot?]*, ["sha256", name, hex]*,
//!   ["webseed", url]*, ["webseed", url, "flat"]*, ["category", c]*,
//!   ["seeders", n]?, ["leechers", n]?

use crate::event::{finalize_event, verify_event, Event, EventTemplate};
use crate::oap::{compute_oap_tree_sha256, compute_oap_tree_sha256_parsed, is_valid_oap_content_id};

fn compacted_tree(description: &str) -> bool {
    let words: Vec<_> = description.split_whitespace().collect();
    words.windows(6).any(|w| {
        w[0].ends_with(|c: char| c.is_ascii_digit())
            && w[1].eq_ignore_ascii_case("total")
            && w[2].eq_ignore_ascii_case("files;")
            && w[3].bytes().all(|c| c.is_ascii_digit())
            && w[4].eq_ignore_ascii_case("inline")
            && w[5].get(..7).is_some_and(|s| s.eq_ignore_ascii_case("entries"))
    })
}

pub const MODEL_EVENT_KIND: u32 = 2003;

/// Public IPFS HTTP gateways used as SHA-256-verified fallbacks when P2P + HF are unreachable.
pub const DEFAULT_IPFS_GATEWAYS: &[&str] = &[
    "https://ipfs.orbitor.dev/ipfs/",
    "https://ipfs.filebase.io/ipfs/",
    "https://dweb.link/ipfs/",
];

fn is_base58btc(b: u8) -> bool {
    matches!(
        b,
        b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
    )
}

/// Validate a CIDv0 (`Qm...`, 46 chars Base58BTC) or CIDv1 (`bafy...`, `bafk...`, `k51...`).
pub fn is_valid_ipfs_cid(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("Qm") {
        return rest.len() == 44 && rest.bytes().all(is_base58btc);
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("bafy")
        .or_else(|| lower.strip_prefix("bafk"))
        .or_else(|| lower.strip_prefix("k51"))
    {
        return rest.len() >= 20
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    }
    false
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Build flat HTTP gateway URLs for an IPFS directory CID (and optional relative path).
pub fn ipfs_gateway_urls(
    cid: &str,
    rel_path: Option<&str>,
    gateways: Option<&[&str]>,
) -> Vec<String> {
    let clean = cid.trim();
    if !is_valid_ipfs_cid(clean) {
        return Vec::new();
    }
    let suffix = match rel_path {
        Some(p) if !p.is_empty() => p
            .split('/')
            .filter(|seg| !seg.is_empty())
            .map(encode_uri_component)
            .collect::<Vec<_>>()
            .join("/"),
        _ => String::new(),
    };
    let gws = gateways.unwrap_or(DEFAULT_IPFS_GATEWAYS);
    gws.iter()
        .map(|gw| {
            let base = if gw.ends_with('/') {
                (*gw).to_string()
            } else {
                format!("{gw}/")
            };
            if suffix.is_empty() {
                format!("{base}{clean}/")
            } else {
                format!("{base}{clean}/{suffix}")
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelType {
    Model,
    Dataset,
}

impl ModelType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModelType::Model => "model",
            ModelType::Dataset => "dataset",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModelFile {
    pub name: String,
    pub size: u64,
    /// official SHA-256 (hex), when published
    pub sha256: Option<String>,
    /// BEP-52 v2 pieces root (hex), when the torrent is v2/hybrid
    pub pieces_root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WebSeed {
    pub url: String,
    /// true ⇒ `base + path` (HF resolve layout); false ⇒ BEP-19 semantics
    pub flat: bool,
}

#[derive(Debug, Default, Clone)]
pub struct ModelPublishInput {
    pub title: String,
    /// org/model, e.g. "meta-llama/Llama-3-70B"
    pub model_id: String,
    pub info_hash_hex: String,
    /// v2 infohash (64 hex) for hybrid/v2 torrents
    pub info_hash_v2_hex: Option<String>,
    /// default "model"; always emitted explicitly
    pub model_type: Option<ModelType>,
    /// upstream commit (e.g. HF `sha`) the bytes are pinned to
    pub revision: Option<String>,
    /// upstream page, e.g. https://huggingface.co/<id>
    pub upstream: Option<String>,
    /// file formats
    pub formats: Vec<String>,
    /// total payload bytes
    pub total_size: Option<u64>,
    pub trackers: Vec<String>,
    pub license: Option<String>,
    pub architecture: Option<String>,
    pub quantization: Option<String>,
    /// parameter count label, e.g. "70B"
    pub params: Option<String>,
    pub files: Vec<ModelFile>,
    /// BEP-19 web seeds (`["webseed", url]`)
    pub web_seeds: Vec<String>,
    /// flat web seeds (`["webseed", url, "flat"]`), e.g. HF resolve bases
    pub flat_web_seeds: Vec<String>,
    /// optional IPFS root directory CIDs (`["ipfs", cid]`) for censorship-resistant fallback
    pub ipfs_cids: Vec<String>,
    pub categories: Vec<String>,
    pub description: Option<String>,
    /// reported swarm stats, optional
    pub seeders: Option<i64>,
    pub leechers: Option<i64>,
    /// override created_at (seconds) for deterministic tests
    pub created_at: Option<i64>,
}

fn is_hex_len(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn build_model_tags(input: &ModelPublishInput) -> Result<Vec<Vec<String>>, String> {
    build_model_tags_with_oap_id(input, None)
}

/// Build NIP-35 `kind:2003` tags with an optional explicit OAP content ID override:
/// - `None`: compute `oap:tree:sha256:<hex>` from `input.files` when complete
/// - `Some(Some(id))`: emit `["i", id]` explicitly (e.g. precomputed before >440 KiB compaction)
/// - `Some(None)`: suppress `["i", "oap:..."]`
pub fn build_model_tags_with_oap_id(
    input: &ModelPublishInput,
    oap_content_id_override: Option<Option<&str>>,
) -> Result<Vec<Vec<String>>, String> {
    let info_hash_hex = input.info_hash_hex.to_lowercase();
    if !is_hex_len(&info_hash_hex, 40) && !is_hex_len(&info_hash_hex, 64) {
        return Err(format!("buildModelTags: invalid infohash \"{}\"", input.info_hash_hex));
    }
    if let Some(t) = input.model_type {
        // only model|dataset are valid; Option enforces this
        let _ = t;
    }
    let mut tags: Vec<Vec<String>> = vec![
        vec!["title".into(), input.title.clone()],
        vec!["t".into(), input.title.clone()], // legacy title (one release)
        vec!["d".into(), input.model_id.clone()],
        vec!["x".into(), info_hash_hex.clone()],
    ];
    if let Some(v2) = &input.info_hash_v2_hex {
        let v2 = v2.to_lowercase();
        if !is_hex_len(&v2, 64) {
            return Err(format!("buildModelTags: invalid v2 infohash \"{}\"", input.info_hash_v2_hex.as_deref().unwrap_or("")));
        }
        tags.push(vec!["i".into(), format!("btmh:1220{v2}")]);
    }
    let size = input.files.iter().try_fold(0u64, |n, f| n.checked_add(f.size))
        .filter(|n| *n <= (1 << 53) - 1).ok_or("invalid file tree size")?;
    let computed = if input.total_size.unwrap_or(size) == size
        && !compacted_tree(input.description.as_deref().unwrap_or_default()) {
        compute_oap_tree_sha256(&input.files)
    } else { None };
    let resolved_oap_id = match oap_content_id_override {
        None => computed,
        Some(None) => None,
        Some(Some(raw)) => {
            let clean = raw.trim().to_ascii_lowercase();
            if !is_valid_oap_content_id(&clean) || computed.as_ref().is_some_and(|id| id != &clean) {
                return Err(format!("buildModelTags: invalid OAP content ID \"{raw}\""));
            }
            Some(clean)
        }
    };
    if let Some(oap_id) = resolved_oap_id {
        tags.push(vec!["i".into(), oap_id]);
    }
    tags.push(vec!["type".into(), input.model_type.unwrap_or(ModelType::Model).as_str().to_string()]);
    if let Some(r) = &input.revision {
        tags.push(vec!["revision".into(), r.clone()]);
    }
    if let Some(u) = &input.upstream {
        tags.push(vec!["upstream".into(), u.clone()]);
    }
    for f in &input.formats {
        tags.push(vec!["format".into(), f.clone()]);
    }
    if let Some(ts) = input.total_size {
        tags.push(vec!["size".into(), ts.to_string()]);
    }
    for tr in &input.trackers {
        tags.push(vec!["tracker".into(), tr.clone()]);
    }
    if let Some(l) = &input.license {
        tags.push(vec!["license".into(), l.clone()]);
    }
    if let Some(a) = &input.architecture {
        tags.push(vec!["architecture".into(), a.clone()]);
    }
    if let Some(q) = &input.quantization {
        tags.push(vec!["quantization".into(), q.clone()]);
    }
    if let Some(p) = &input.params {
        tags.push(vec!["params".into(), p.clone()]);
    }
    for f in &input.files {
        let mut ft = vec!["file".into(), f.name.clone(), f.size.to_string()];
        if let Some(pr) = &f.pieces_root {
            let pr = pr.to_lowercase();
            if !is_hex_len(&pr, 64) {
                return Err(format!("buildModelTags: invalid pieces root for \"{}\"", f.name));
            }
            ft.push(pr);
        }
        tags.push(ft);
        if let Some(s) = &f.sha256 {
            tags.push(vec!["sha256".into(), f.name.clone(), s.to_lowercase()]);
        }
    }
    for ws in &input.web_seeds {
        tags.push(vec!["webseed".into(), ws.clone()]);
    }
    for ws in &input.flat_web_seeds {
        tags.push(vec!["webseed".into(), ws.clone(), "flat".into()]);
    }
    let mut seen_ipfs: Vec<String> = Vec::new();
    for raw_cid in &input.ipfs_cids {
        let cid = raw_cid.trim();
        if cid.is_empty() || !is_valid_ipfs_cid(cid) {
            return Err(format!("buildModelTags: invalid IPFS CID \"{raw_cid}\""));
        }
        if !seen_ipfs.iter().any(|c| c == cid) {
            seen_ipfs.push(cid.to_string());
            tags.push(vec!["ipfs".into(), cid.to_string()]);
        }
    }
    for c in &input.categories {
        tags.push(vec!["category".into(), c.clone()]);
    }
    if let Some(s) = input.seeders {
        tags.push(vec!["seeders".into(), s.to_string()]);
    }
    if let Some(l) = input.leechers {
        tags.push(vec!["leechers".into(), l.to_string()]);
    }
    Ok(tags)
}

/// Create and sign a kind-2003 event.
pub fn create_model_event(input: &ModelPublishInput, secret_key: &[u8; 32]) -> Result<Event, String> {
    create_model_event_with_oap_id(input, None, secret_key)
}

/// Create and sign a kind-2003 event with an optional explicit OAP content ID override.
pub fn create_model_event_with_oap_id(
    input: &ModelPublishInput,
    oap_content_id_override: Option<Option<&str>>,
    secret_key: &[u8; 32],
) -> Result<Event, String> {
    let tags = build_model_tags_with_oap_id(input, oap_content_id_override)?;
    let template = EventTemplate {
        kind: MODEL_EVENT_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags,
        content: input.description.clone().unwrap_or_default(),
    };
    Ok(finalize_event(&template, secret_key))
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModelFile {
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub pieces_root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedModelEvent {
    pub event: Event,
    pub title: String,
    pub model_id: String,
    pub info_hash_hex: String,
    /// v2 infohash (64 hex) from `["i", "btmh:1220…"]`
    pub info_hash_v2: Option<String>,
    /// Unconfirmed publisher tag, never used for matching.
    pub claimed_oap_content_id: Option<String>,
    /// Computed from complete signed file metadata.
    pub oap_content_id: Option<String>,
    /// "model" unless the event says `["type", "dataset"]`
    pub model_type: ModelType,
    pub revision: Option<String>,
    pub upstream: Option<String>,
    /// de-duplicated, lowercase
    pub formats: Vec<String>,
    /// `size` tag when valid, else the sum of file sizes
    pub total_size: u64,
    pub trackers: Vec<String>,
    pub license: Option<String>,
    pub architecture: Option<String>,
    pub quantization: Option<String>,
    pub params: Option<String>,
    pub base_model: Option<String>,
    pub files: Vec<ParsedModelFile>,
    /// every web seed URL (flat and BEP-19), in tag order
    pub web_seeds: Vec<String>,
    /// web seeds with their URL semantics
    pub web_seed_entries: Vec<WebSeed>,
    /// optional IPFS root directory CIDs from `["ipfs", "<cid>"]` tags
    pub ipfs_cids: Vec<String>,
    pub categories: Vec<String>,
    pub description: String,
}

/// Reject events dated more than 10 minutes in the future (prevents newest-wins hijacking).
pub const MAX_FUTURE_SKEW_SEC: i64 = 600;

fn is_valid_revision(rev: &str) -> bool {
    if rev.is_empty() || rev.len() > 64 {
        return false;
    }
    if rev == "." || rev == ".." || rev.contains("..") {
        return false;
    }
    rev.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a kind:2003 `d` / `model_id` against path traversal and control characters.
pub fn is_safe_model_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 || raw.trim().is_empty() {
        return false;
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') {
        return false;
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    raw.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn percent_decode_segment(seg: &str) -> Option<String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Sanitize an optional `upstream` URL tag: require http(s), no credentials,
/// and no raw or percent-encoded `.` / `..` path traversal segments.
pub fn sanitize_upstream_url(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let after_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        return None;
    };
    let (authority, rest) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], Some(&after_scheme[idx..])),
        None => (after_scheme.split(['?', '#']).next().unwrap_or(""), None),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(path_and_query) = rest {
        let raw_path = path_and_query.split(['?', '#']).next().unwrap_or("");
        for seg in raw_path.split('/') {
            let decoded = percent_decode_segment(seg)?;
            if decoded == "." || decoded == ".." || decoded.contains('/') || decoded.contains('\\') {
                return None;
            }
        }
    }
    Some(trimmed.to_string())
}

/// Verify the signature (strict) and extract structured fields.
/// Returns None for wrong kind, bad signature, future timestamp, invalid infohash,
/// invalid revision/file size, or missing required tags.
pub fn parse_model_event(event: &Event) -> Option<ParsedModelEvent> {
    parse_model_event_with_opts(event, true)
}

/// Extract structured NIP-35 fields, optionally skipping BIP-340 signature
/// re-verification when reading events already verified on relay ingest.
pub fn parse_model_event_with_opts(
    event: &Event,
    verify_signature: bool,
) -> Option<ParsedModelEvent> {
    if event.kind != MODEL_EVENT_KIND {
        return None;
    }
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if event.created_at > now_sec.saturating_add(MAX_FUTURE_SKEW_SEC) {
        return None;
    }
    if verify_signature && !verify_event(event) {
        return None;
    }

    let by_tag = |name: &str| -> Vec<&Vec<String>> {
        event.tags.iter().filter(|t| t.first().map(|s| s.as_str()) == Some(name)).collect()
    };
    let first = |name: &str| -> Option<String> {
        by_tag(name).first().and_then(|t| t.get(1)).filter(|s| !s.is_empty()).cloned()
    };

    // NIP-35 `title` wins; legacy events carry the title in `t`
    let title = first("title").or_else(|| first("t"))?;
    let openface_repo = by_tag("openface_repo").first().copied();
    let of_type = openface_repo
        .and_then(|t| t.get(1))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let of_repo_id = openface_repo
        .and_then(|t| t.get(2))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let of_subset = openface_repo
        .and_then(|t| t.get(3))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let of_revision = openface_repo
        .and_then(|t| t.get(4))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let model_id = match of_repo_id {
        Some(ref repo) => match of_subset {
            Some(ref sub) => format!("{repo}--{sub}"),
            None => repo.clone(),
        },
        None => first("d")?,
    };
    if !is_safe_model_id(&model_id) {
        return None;
    }

    let mut info_hash_v2: Option<String> = None;
    let mut oap_content_id: Option<String> = None;
    for t in by_tag("i") {
        if let Some(v) = t.get(1) {
            let v = v.to_lowercase();
            if info_hash_v2.is_none() {
                if let Some(rest) = v.strip_prefix("btmh:1220") {
                    if is_hex_len(rest, 64) {
                        info_hash_v2 = Some(rest.to_string());
                        continue;
                    }
                }
            }
            if oap_content_id.is_none() && is_valid_oap_content_id(&v) {
                oap_content_id = Some(v);
            }
        }
    }
    if info_hash_v2.is_none() {
        for t in by_tag("btmh") {
            if let Some(v) = t.get(1) {
                let v = v.to_lowercase();
                if let Some(rest) = v.strip_prefix("1220") {
                    if is_hex_len(rest, 64) {
                        info_hash_v2 = Some(rest.to_string());
                        break;
                    }
                }
            }
        }
    }

    let info_hash_hex = first("x")
        .or_else(|| info_hash_v2.clone())?
        .to_lowercase();
    if !(is_hex_len(&info_hash_hex, 40) || is_hex_len(&info_hash_hex, 64)) {
        return None;
    }
    let revision = first("revision").or(of_revision);
    if let Some(ref rev) = revision {
        if !is_valid_revision(rev) {
            return None;
        }
    }

    let mut sha256_by_name: Vec<(String, String)> = Vec::new();
    for t in by_tag("sha256") {
        if let (Some(name), Some(hex)) = (t.get(1), t.get(2)) {
            let h = hex.to_lowercase();
            if !name.is_empty() && is_hex_len(&h, 64) {
                sha256_by_name.push((name.clone(), h));
            }
        }
    }
    let mut files: Vec<ParsedModelFile> = Vec::new();
    for t in by_tag("file") {
        let name = t.get(1).cloned().unwrap_or_default();
        let size = match t.get(2) {
            Some(s) if !s.is_empty() => s.parse::<u64>().ok()?,
            _ => 0,
        };
        let inline_sha = t
            .get(4)
            .map(|s| s.to_lowercase())
            .filter(|h| is_hex_len(h, 64));
        let mut f = ParsedModelFile {
            name: name.clone(),
            size,
            sha256: sha256_by_name
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, h)| h.clone())
                .or(inline_sha),
            pieces_root: None,
        };
        if let Some(pr) = t.get(3) {
            let pr = pr.to_lowercase();
            if is_hex_len(&pr, 64) {
                f.pieces_root = Some(pr);
            }
        }
        files.push(f);
    }

    let explicit_type = first("type");
    let model_type = if explicit_type.as_deref() == Some("dataset")
        || (explicit_type.is_none() && of_type.as_deref() == Some("dataset"))
    {
        ModelType::Dataset
    } else {
        ModelType::Model
    };

    let files_total_size = files.iter().try_fold(0u64, |n, f| n.checked_add(f.size))?;
    let total_size = match first("size") {
        Some(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<u64>().ok()?
        }
        _ => files_total_size,
    };
    if total_size.max(files_total_size) > (1 << 53) - 1 { return None; }
    let claimed = oap_content_id;
    let oap_content_id = if files_total_size == total_size && !compacted_tree(&event.content) {
        compute_oap_tree_sha256_parsed(&files)
    } else { None };

    fn is_flat_hf_resolve_url(u: &str) -> bool {
        let lower = u.trim_end_matches('/').to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("https://huggingface.co/") else {
            return false;
        };
        let rest = rest.strip_prefix("datasets/").unwrap_or(rest);
        let segs: Vec<&str> = rest.split('/').collect();
        segs.len() == 4 && segs[2] == "resolve" && !segs[0].is_empty() && !segs[1].is_empty() && !segs[3].is_empty()
    }

    let web_seed_entries: Vec<WebSeed> = by_tag("webseed")
        .iter()
        .filter(|t| t.get(1).map(|s| !s.is_empty()).unwrap_or(false))
        .map(|t| {
            let url = t.get(1).cloned().unwrap();
            let flat = t.get(2).map(|s| s == "flat").unwrap_or(false) || is_flat_hf_resolve_url(&url);
            WebSeed { url, flat }
        })
        .collect();

    let mut formats: Vec<String> = Vec::new();
    for t in by_tag("format") {
        if let Some(s) = t.get(1) {
            let s = s.to_lowercase();
            if !s.is_empty() && !formats.contains(&s) {
                formats.push(s);
            }
        }
    }
    let mut trackers: Vec<String> = Vec::new();
    for t in by_tag("tracker") {
        if let Some(s) = t.get(1) {
            if !s.is_empty() && !trackers.contains(s) {
                trackers.push(s.clone());
            }
        }
    }
    let mut ipfs_cids: Vec<String> = Vec::new();
    for t in by_tag("ipfs") {
        if let Some(s) = t.get(1) {
            let cid = s.trim();
            if !cid.is_empty() && is_valid_ipfs_cid(cid) && !ipfs_cids.iter().any(|c| c == cid) {
                ipfs_cids.push(cid.to_string());
            }
        }
    }

    Some(ParsedModelEvent {
        event: event.clone(),
        title,
        model_id,
        info_hash_hex: info_hash_hex.to_lowercase(),
        info_hash_v2,
        claimed_oap_content_id: claimed.filter(|id| Some(id) != oap_content_id.as_ref()),
        oap_content_id,
        model_type,
        revision,
        upstream: sanitize_upstream_url(first("upstream")),
        formats,
        total_size,
        trackers,
        license: first("license"),
        architecture: first("architecture"),
        quantization: first("quantization"),
        params: first("params"),
        base_model: first("base_model"),
        files,
        web_seeds: web_seed_entries.iter().map(|w| w.url.clone()).collect(),
        web_seed_entries,
        ipfs_cids,
        categories: by_tag("category")
            .iter()
            .filter_map(|t| t.get(1))
            .filter(|s| !s.is_empty())
            .cloned()
            .collect(),
        description: event.content.clone(),
    })
}

// ---------------------------------------------------------------------------
// Format detection (file extensions → `format` tags / search facets)
// ---------------------------------------------------------------------------

fn format_by_ext(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "gguf" => "gguf",
        "ggml" => "ggml",
        "safetensors" => "safetensors",
        "bin" => "bin",
        "pt" | "pth" => "pytorch",
        "ckpt" => "ckpt",
        "onnx" => "onnx",
        "h5" => "h5",
        "keras" => "keras",
        "tflite" => "tflite",
        "msgpack" => "msgpack",
        "mlmodel" => "coreml",
        "npz" | "npy" => "numpy",
        "parquet" => "parquet",
        "arrow" => "arrow",
        "jsonl" | "ndjson" => "jsonl",
        "csv" => "csv",
        "tsv" => "tsv",
        "tar" => "tar",
        "zip" => "zip",
        "zst" => "zstd",
        "txt" => "text",
        "json" => "json",
        _ => return None,
    })
}

/// Formats that only count as payload in datasets (configs/docs in models).
const DATASET_ONLY: &[&str] = &["json", "text", "tar", "zip", "zstd", "csv", "tsv", "jsonl"];
const COMPRESSION: &[&str] = &["gz", "bz2", "xz", "zst", "lz4"];

/// Derive format tags from file names (lowercase, de-duplicated, sorted).
/// For models, metadata-ish formats (json/txt/archives/tables) are ignored.
pub fn detect_formats(file_names: &[String], model_type: ModelType) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for full in file_names {
        let base = full.rsplit('/').next().unwrap_or("").to_lowercase();
        if base.starts_with('.') || base == "readme.md" {
            continue;
        }
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() < 2 {
            continue;
        }
        let mut ext = *parts.last().unwrap();
        if COMPRESSION.contains(&ext) && parts.len() >= 3 {
            if let Some(inner) = format_by_ext(parts[parts.len() - 2]) {
                let _ = inner;
                ext = parts[parts.len() - 2];
            }
        }
        let Some(fmt) = format_by_ext(ext) else { continue };
        if model_type == ModelType::Model && DATASET_ONLY.contains(&fmt) {
            continue;
        }
        if !out.iter().any(|f| f == fmt) {
            out.push(fmt.to_string());
        }
    }
    out.sort();
    out
}