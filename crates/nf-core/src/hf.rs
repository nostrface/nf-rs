//! Hugging Face import helpers. Rust parity of `apps/cli/src/hf.ts`.
//!
//!   GET /api/{models|datasets}/<id>[/revision/<rev>]   repo info (+ `sha`)
//!   GET /api/{models|datasets}/<id>/tree/<sha>?recursive=true
//!                                                     per-file size + LFS
//!                                                     sha256 (paginated
//!                                                     via Link rel="next")
//!
//! The commit `sha` becomes the kind-2003 `revision`; per-file SHA-256 comes
//! from upstream LFS metadata (not a local recompute); the flat web seed
//! `https://huggingface.co/[datasets/]<id>/resolve/<sha>/` is pinned to that
//! commit so the bytes can't drift.
//!
//! Parsers are pure (unit-tested on fixtures); `fetch_hf_repo` adds fetch with
//! a hard timeout and a token passthrough. HTTP is plain HTTP/1.1 over TCP
//! (enough for the mocked local server used by the tests and by operators
//! behind a local mirror); the endpoint can be overridden for testing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::Value;

use crate::magnet::percent_encode;
use crate::nip35::{detect_formats, ModelFile, ModelPublishInput, ModelType};

pub const HF_ENDPOINT: &str = "https://huggingface.co";
pub const HF_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfRepoType {
    Model,
    Dataset,
}

impl HfRepoType {
    pub fn as_str(&self) -> &'static str {
        match self {
            HfRepoType::Model => "model",
            HfRepoType::Dataset => "dataset",
        }
    }

    fn as_model_type(&self) -> ModelType {
        match self {
            HfRepoType::Model => ModelType::Model,
            HfRepoType::Dataset => ModelType::Dataset,
        }
    }

    fn type_prefix(&self) -> &'static str {
        match self {
            HfRepoType::Dataset => "datasets/",
            HfRepoType::Model => "",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HfFile {
    pub name: String,
    pub size: Option<u64>,
    /// upstream LFS SHA-256 (hex), when the file is LFS-tracked
    pub sha256: Option<String>,
    /// git blob oid (sha1 hex) as reported by the tree API
    pub git_oid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HfImport {
    pub model_id: String,
    pub title: String,
    pub repo_type: HfRepoType,
    /// upstream commit sha the metadata (and web seed) is pinned to
    pub revision: Option<String>,
    /// https://huggingface.co/[datasets/]<id>
    pub upstream: String,
    /// flat web seed base pinned to `revision` (trailing slash)
    pub web_seed: Option<String>,
    /// SPDX-style license, when detectable from tags / card data
    pub license: Option<String>,
    /// architecture label, e.g. "llama" (models)
    pub architecture: Option<String>,
    /// parameter count label, e.g. "70B" (models)
    pub params: Option<String>,
    pub files: Vec<HfFile>,
    pub formats: Vec<String>,
    pub total_size: u64,
    pub tags: Vec<String>,
    pub gated: bool,
    pub source: String,
}

#[derive(Debug, Default)]
pub struct HfImportOptions {
    pub repo_type: Option<HfRepoType>,
    /// branch/tag/commit to resolve; default the repo's default branch
    pub revision: Option<String>,
    pub timeout_ms: Option<u64>,
    pub token: Option<String>,
    pub endpoint: Option<String>,
    /// skip the tree call (no per-file sha256)
    pub skip_tree: bool,
    /// id used when the API response carries no id of its own
    pub fallback_id: Option<String>,
}

/// https://huggingface.co/[datasets/]<id>
pub fn hf_upstream_url(id: &str, repo_type: HfRepoType, endpoint: &str) -> String {
    format!("{endpoint}/{}{}", repo_type.type_prefix(), encode_id(id))
}

/// Flat web seed base: https://huggingface.co/[datasets/]<id>/resolve/<rev>/
pub fn hf_resolve_base(id: &str, revision: &str, repo_type: HfRepoType, endpoint: &str) -> String {
    format!("{}/resolve/{}/", hf_upstream_url(id, repo_type, endpoint), percent_encode(revision))
}

fn encode_id(id: &str) -> String {
    id.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalize a parameter-count number (HF safetensors.parameters.total).
pub fn format_params(n: Option<f64>) -> Option<String> {
    let n = n?;
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    if n >= 1e9 {
        return Some(format!("{}B", trim_num(n / 1e9)));
    }
    if n >= 1e6 {
        return Some(format!("{}M", trim_num(n / 1e6)));
    }
    if n >= 1e3 {
        return Some(format!("{}K", trim_num(n / 1e3)));
    }
    Some(format!("{}", n as i64))
}

/// `x.toFixed(2)` with trailing zeros stripped (JS trimNum).
fn trim_num(x: f64) -> String {
    let s = format!("{x:.2}");
    let s = s.trim_end_matches('0');
    let s = s.trim_end_matches('.');
    s.to_string()
}

/// Detect an SPDX-ish license from HF tags (e.g. "license:apache-2.0",
/// "mit", "cc-by-4.0"). Returns the lowercased SPDX token.
pub fn detect_license(tags: &[String]) -> Option<String> {
    for t in tags {
        if let Some(rest) = t.strip_prefix("license:") {
            if is_spdx_like(rest) {
                return Some(rest.to_lowercase());
            }
        }
    }
    // bare tag that looks like a license
    for t in tags {
        let lower = t.to_lowercase();
        if is_bare_license(&lower) {
            return Some(lower);
        }
    }
    None
}

/// `[a-z0-9.+-]+` like the TS char class (case-insensitive match).
fn is_spdx_like(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

fn is_bare_license(lower: &str) -> bool {
    // ^(mit|apache-\d(\.\d)?|bsd-\d|gpl-\d(\.\d)?|agpl-\d(\.\d)?|lgpl|
    //   cc-by(-sa)?-\d(\.\d)?|unlicense|mpl-\d(\.\d)?|wtfpl)$  (case-insensitive)
    static PREFIXES: &[(&str, bool)] = &[
        ("mit", false), ("apache-", true), ("bsd-", true), ("gpl-", true), ("agpl-", true),
        ("lgpl", false), ("cc-by-", true), ("unlicense", false), ("mpl-", true), ("wtfpl", false),
    ];
    for (prefix, needs_digits) in PREFIXES {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if !needs_digits {
                return true;
            }
            // cc-by- accepts an optional -sa- before the version (TS: cc-by(-sa)?-\d(\.\d)?)
            let mut rest = rest;
            if *prefix == "cc-by-" {
                if let Some(after_sa) = rest.strip_prefix("sa-") {
                    rest = after_sa;
                }
            }
            // digits with an optional .digits tail
            let mut di = 0;
            let bytes = rest.as_bytes();
            while di < bytes.len() && bytes[di].is_ascii_digit() {
                di += 1;
            }
            if di == 0 {
                continue;
            }
            if di < bytes.len() && bytes[di] == b'.' {
                di += 1;
                while di < bytes.len() && bytes[di].is_ascii_digit() {
                    di += 1;
                }
            }
            return di == rest.len();
        }
    }
    false
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse `GET /api/{models|datasets}/<id>` into kind-2003-ready metadata.
/// Tolerant of missing fields; sizes are None when HF omits them.
pub fn parse_hf_repo_api(body: &Value, options: &HfImportOptions) -> Result<HfImport, String> {
    let repo_type = options.repo_type.unwrap_or(HfRepoType::Model);
    let Some(o) = body.as_object() else {
        return Err("hf-import: Hugging Face API returned no usable JSON".into());
    };
    let model_id = o.get("modelId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_string)
        .or_else(|| o.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_string))
        .or_else(|| options.fallback_id.clone())
        .ok_or_else(|| format!("hf-import: response has no {} id", repo_type.as_str()))?;

    let tags: Vec<String> = o
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|t| t.as_str()).map(str::to_string).collect())
        .unwrap_or_default();
    let card = o.get("cardData");

    let mut architecture: Option<String> = None;
    let mut params: Option<String> = None;
    if repo_type == HfRepoType::Model {
        // architecture: config.architectures[0] lowercased, else config.model_type
        let config = o.get("config");
        if let Some(a) = config.and_then(|c| c.get("architectures")).and_then(|a| a.as_array()) {
            if let Some(first) = a.first().and_then(|v| v.as_str()) {
                architecture = Some(first.to_lowercase());
            }
        }
        if architecture.is_none() {
            if let Some(mt) = config.and_then(|c| c.get("model_type")).and_then(|v| v.as_str()) {
                architecture = Some(mt.to_lowercase());
            }
        }
        params = format_params(
            o.get("safetensors")
                .and_then(|s| s.get("parameters"))
                .and_then(|p| p.get("total"))
                .and_then(|v| v.as_f64()),
        );
    }

    let mut license = detect_license(&tags);
    if license.is_none() {
        let cl = card.and_then(|c| c.get("license"));
        let lic = cl
            .and_then(|v| {
                if let Some(arr) = v.as_array() {
                    arr.first().and_then(|x| x.as_str()).map(str::to_string)
                } else {
                    v.as_str().map(str::to_string)
                }
            });
        if let Some(lic) = lic {
            if is_spdx_like(&lic.to_lowercase()) {
                license = Some(lic.to_lowercase());
            }
        }
    }

    // file list: siblings[].rfilename with optional size
    let mut files: Vec<HfFile> = Vec::new();
    if let Some(siblings) = o.get("siblings").and_then(|s| s.as_array()) {
        for sibling in siblings {
            let Some(name) = sibling.get("rfilename").and_then(|v| v.as_str()) else { continue };
            let size = sibling.get("size").and_then(|v| v.as_u64());
            files.push(HfFile { name: name.to_string(), size, sha256: None, git_oid: None });
        }
    }

    let total_size: u64 = files.iter().filter_map(|f| f.size).sum();
    let title = if repo_type == HfRepoType::Dataset {
        card.and_then(|c| c.get("pretty_name")).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| model_id.clone())
    } else {
        match o.get("pipeline_tag").and_then(|v| v.as_str()) {
            Some(p) => format!("{model_id} ({p})"),
            None => model_id.clone(),
        }
    };
    let revision = o.get("sha").and_then(|v| v.as_str()).filter(|s| is_hex40(s)).map(str::to_lowercase);
    let endpoint = options.endpoint.as_deref().unwrap_or(HF_ENDPOINT);

    let formats = detect_formats(&files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(), repo_type.as_model_type());
    let mut imp = HfImport {
        model_id: model_id.clone(),
        title,
        repo_type,
        revision: None,
        upstream: hf_upstream_url(&model_id, repo_type, endpoint),
        web_seed: None,
        license,
        architecture,
        params,
        files,
        formats,
        total_size,
        tags,
        gated: false,
        source: "huggingface.co".into(),
    };
    if let Some(rev) = revision {
        imp.web_seed = Some(hf_resolve_base(&model_id, &rev, repo_type, endpoint));
        imp.revision = Some(rev);
    }
    let gated = o.get("gated");
    if gated.is_some() && gated.and_then(|v| v.as_bool()) != Some(false) {
        imp.gated = true;
    }
    Ok(imp)
}

/// Parse one page of `GET /api/.../tree/<rev>?recursive=true` (files only).
pub fn parse_hf_tree(body: &Value) -> Result<Vec<HfFile>, String> {
    let Some(arr) = body.as_array() else {
        return Err("hf-import: tree API returned non-array JSON".to_string());
    };
    let mut out: Vec<HfFile> = Vec::new();
    for e in arr {
        let Some(entry) = e.as_object() else { continue };
        if entry.get("type").and_then(|v| v.as_str()) != Some("file") {
            continue;
        }
        let Some(path) = entry.get("path").and_then(|v| v.as_str()) else { continue };
        let mut size = entry.get("size").and_then(|v| v.as_u64());
        let mut git_oid = None;
        let mut sha256 = None;
        if let Some(oid) = entry.get("oid").and_then(|v| v.as_str()).filter(|s| is_hex40(s)) {
            git_oid = Some(oid.to_lowercase());
        }
        if let Some(lfs) = entry.get("lfs").and_then(|v| v.as_object()) {
            if let Some(oid) = lfs.get("oid").and_then(|v| v.as_str()) {
                let sha = oid.strip_prefix("sha256:").unwrap_or(oid);
                if is_hex64(sha) {
                    sha256 = Some(sha.to_lowercase());
                }
            }
            if let Some(s) = lfs.get("size").and_then(|v| v.as_u64()) {
                size = Some(s);
            }
        }
        out.push(HfFile { name: path.to_string(), size, sha256, git_oid });
    }
    Ok(out)
}

/// Replace the siblings-derived file list with tree-API files (sizes + LFS
/// sha256), recomputing totals and formats.
pub fn merge_hf_tree(mut imp: HfImport, tree_files: Vec<HfFile>) -> HfImport {
    let mut files = tree_files;
    files.sort_by(|a, b| a.name.cmp(&b.name));
    imp.total_size = files.iter().filter_map(|f| f.size).sum();
    imp.formats = detect_formats(&files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(), imp.repo_type.as_model_type());
    imp.files = files;
    imp
}

/// `Link: <url>; rel="next"` → url
pub fn next_link(header: Option<&str>) -> Option<String> {
    let header = header?;
    for part in header.split(',') {
        // /<([^>]+)>\s*;\s*rel="?next"?/i
        let Some(lt) = part.find('<') else { continue };
        let Some(gt) = part[lt..].find('>') else { continue };
        let gt = lt + gt;
        let rest = &part[gt + 1..];
        let lower = rest.to_lowercase();
        if lower.contains("rel=\"next\"") || lower.contains("rel=next") {
            return Some(part[lt + 1..gt].to_string());
        }
    }
    None
}

/// Fill a kind-2003 publish input from the import.
pub fn to_publish_input(imp: &HfImport, description: Option<String>, created_at: Option<i64>) -> ModelPublishInput {
    let files: Vec<ModelFile> = imp
        .files
        .iter()
        .filter(|f| f.size.unwrap_or(0) > 0)
        .map(|f| ModelFile {
            name: f.name.clone(),
            size: f.size.unwrap_or(0),
            sha256: f.sha256.clone(),
            pieces_root: None,
        })
        .collect();
    let flat_web_seeds: Vec<String> = imp.web_seed.as_ref().map(|w| vec![w.clone()]).unwrap_or_default();
    ModelPublishInput {
        title: imp.title.clone(),
        model_id: imp.model_id.clone(),
        info_hash_hex: String::new(),
        info_hash_v2_hex: None,
        model_type: Some(imp.repo_type.as_model_type()),
        revision: imp.revision.clone(),
        upstream: Some(imp.upstream.clone()),
        formats: imp.formats.clone(),
        total_size: if imp.total_size == 0 { None } else { Some(imp.total_size) },
        trackers: Vec::new(),
        license: imp.license.clone(),
        architecture: imp.architecture.clone(),
        quantization: None,
        params: imp.params.clone(),
        files,
        web_seeds: Vec::new(),
        flat_web_seeds,
        categories: Vec::new(),
        description,
        created_at,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP client (plain HTTP/1.1 over TCP; enough for the mocked
// local endpoint used by tests and and local mirrors).
// ---------------------------------------------------------------------------

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or("hf: only http:// endpoints are supported (no TLS in this build)")?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "hf: bad port")?),
        None => (hostport.to_string(), 80),
    };
    Ok((host, port, format!("/{path}")))
}

/// GET a JSON document; returns (body, Link header). Non-200 → Err.
pub fn http_get_json(url: &str, token: Option<&str>, timeout_ms: u64) -> Result<(Value, Option<String>), String> {
    let (host, port, path) = parse_http_url(url)?;
    let addr: SocketAddr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("hf connect error: {e}"))?
        .next()
        .ok_or("hf connect error: no addresses")?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .map_err(|e| format!("hf connect error: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms))).map_err(|e| e.to_string())?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/json\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| format!("hf request error: {e}"))?;

    // read headers
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => break None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
                if raw.len() > 256 * 1024 {
                    break None;
                }
            }
            Err(e) => return Err(format!("hf response error: {e}")),
        }
    };
    let (head, body_start) = match header_end {
        Some(end) => (&raw[..end], end),
        None => return Err("hf response: malformed headers".to_string()),
    };
    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or("hf response: empty")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut link_header: Option<String> = None;
    for line in lines {
        let lower = line.to_lowercase();
        if let Some(v) = lower.strip_prefix("link:") {
            link_header = Some(v.trim().to_string());
        }
    }
    let mut body = raw[body_start..].to_vec();
    // read the rest
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    if status == 0 {
        return Err("hf response: empty status".to_string());
    }
    if status != 200 {
        return Err(format!("hf response: HTTP {status}"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("hf response: bad JSON: {e}"))?;
    Ok((v, link_header))
}

/// Fetch repo info (+ recursive tree for LFS sha256) for a model or dataset.
pub fn fetch_hf_repo(id: &str, options: &HfImportOptions) -> Result<HfImport, String> {
    let repo_type = options.repo_type.unwrap_or(HfRepoType::Model);
    // ID_RE: /^(?:[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+$/
    if !is_repo_id(id) {
        return Err(format!("hf-import: invalid {} id \"{id}\" (expected org/name)", repo_type.as_str()));
    }
    let endpoint = options
        .endpoint
        .as_deref()
        .unwrap_or(HF_ENDPOINT)
        .trim_end_matches('/')
        .to_string();
    let timeout_ms = options.timeout_ms.unwrap_or(HF_TIMEOUT_MS);
    let api = format!("{endpoint}/api/{}s/{}", repo_type.as_str(), encode_id(id));
    let info_url = match &options.revision {
        Some(rev) => format!("{api}/revision/{}", percent_encode(rev)),
        None => api.clone(),
    };
    let (body, _link) = match http_get_json(&info_url, options.token.as_deref(), timeout_ms) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("HTTP 404") {
                let hint = if repo_type != HfRepoType::Dataset { " (is it a dataset? pass --dataset)" } else { "" };
                return Err(format!("hf-import: {} \"{id}\" not found on huggingface.co (HTTP 404){hint}", repo_type.as_str()));
            }
            if e.contains("HTTP 401") || e.contains("HTTP 403") {
                return Err(format!(
                    "hf-import: huggingface.co refused the request ({e}) — gated or private repo? set HF_TOKEN"
                ));
            }
            return Err(format!("hf-import: cannot reach huggingface.co ({e}) — check your network or Tor/proxy setup"));
        }
    };
    let mut imp = parse_hf_repo_api(&body, &HfImportOptions {
        repo_type: Some(repo_type),
        endpoint: Some(endpoint.clone()),
        fallback_id: Some(id.to_string()),
        ..Default::default()
    })?;
    if options.skip_tree {
        return Ok(imp);
    }

    let tree_rev = imp.revision.clone().or_else(|| options.revision.clone()).unwrap_or_else(|| "main".to_string());
    let mut url: Option<String> = Some(format!("{api}/tree/{}?recursive=true", percent_encode(&tree_rev)));
    let mut tree_files: Vec<HfFile> = Vec::new();
    for _page in 0..1000 {
        let Some(u) = url.take() else { break };
        let (tree_body, link) = http_get_json(&u, options.token.as_deref(), timeout_ms)?;
        tree_files.extend(parse_hf_tree(&tree_body)?);
        url = next_link(link.as_deref());
    }
    imp = merge_hf_tree(imp, tree_files);
    Ok(imp)
}

fn is_repo_id(id: &str) -> bool {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let parts: Vec<&str> = id.split('/').collect();
    if parts.len() > 2 || parts.iter().any(|p| p.is_empty() || !p.chars().all(ok_char)) {
        return false;
    }
    true
}