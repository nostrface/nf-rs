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
// HTTP(S) client via ureq + rustls (supports https://huggingface.co & local http://)
// ---------------------------------------------------------------------------

fn is_token_eligible_url(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("https://") {
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        if auth.is_empty() || auth.contains('@') {
            return false;
        }
        let host = auth.split(':').next().unwrap_or("").to_ascii_lowercase();
        return host == "huggingface.co" || host == "hf.co";
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        if auth.is_empty() || auth.contains('@') {
            return false;
        }
        if auth.starts_with("[::1]") {
            return true;
        }
        let host = auth.split(':').next().unwrap_or("").to_ascii_lowercase();
        return host == "127.0.0.1" || host == "localhost" || host == "::1";
    }
    false
}

/// GET a JSON document over HTTP or HTTPS; returns (body, Link header). Non-200 → Err.
pub fn http_get_json(url: &str, token: Option<&str>, timeout_ms: u64) -> Result<(Value, Option<String>), String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(timeout_ms)))
        .http_status_as_error(false)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut req = agent
        .get(url)
        .header("Accept", "application/json")
        .header("User-Agent", concat!("nf-rs/", env!("CARGO_PKG_VERSION")));
    if let Some(t) = token {
        if !t.is_empty() && is_token_eligible_url(url) {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
    }
    let mut resp = req.call().map_err(|e| format!("hf request error: {e}"))?;
    let status = resp.status().as_u16();
    let link_header = resp
        .headers()
        .get("link")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());
    if status != 200 {
        return Err(format!("hf response: HTTP {status}"));
    }
    let body = resp
        .body_mut()
        .read_to_vec()
        .map_err(|e| format!("hf response error: {e}"))?;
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

pub fn is_hf_repo_id(id: &str) -> bool {
    is_repo_id(id.trim())
}

fn is_repo_id(id: &str) -> bool {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let parts: Vec<&str> = id.split('/').collect();
    if parts.len() > 2 || parts.iter().any(|p| p.is_empty() || !p.chars().all(ok_char)) {
        return false;
    }
    true
}

#[derive(Debug, Default)]
pub struct HfSearchOptions {
    pub repo_type: Option<HfRepoType>,
    pub limit: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub token: Option<String>,
    pub endpoint: Option<String>,
}

/// Search Hugging Face Hub (`GET /api/{models|datasets}?search=<q>&limit=<n>&full=true`).
pub fn search_hf_repos(query: &str, options: &HfSearchOptions) -> Result<Vec<HfImport>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let repo_type = options.repo_type.unwrap_or(HfRepoType::Model);
    let limit = options.limit.unwrap_or(20).clamp(1, 100);
    let endpoint = options
        .endpoint
        .as_deref()
        .unwrap_or(HF_ENDPOINT)
        .trim_end_matches('/')
        .to_string();
    let timeout_ms = options.timeout_ms.unwrap_or(HF_TIMEOUT_MS);
    let url = format!(
        "{endpoint}/api/{}s?search={}&limit={limit}&full=true",
        repo_type.as_str(),
        percent_encode(q)
    );
    let (body, _) = http_get_json(&url, options.token.as_deref(), timeout_ms)?;
    parse_hf_search_results(&body, repo_type, &endpoint)
}

pub fn parse_hf_search_results(
    body: &Value,
    repo_type: HfRepoType,
    endpoint: &str,
) -> Result<Vec<HfImport>, String> {
    let Some(arr) = body.as_array() else {
        return Err("hf-search: expected JSON array".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Ok(imp) = parse_hf_repo_api(
            item,
            &HfImportOptions {
                repo_type: Some(repo_type),
                endpoint: Some(endpoint.to_string()),
                ..Default::default()
            },
        ) {
            if !imp.model_id.is_empty() {
                out.push(imp);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct HfCommitInfo {
    pub id: String,
    pub title: String,
    pub created_at: i64,
}

/// Fetch upstream commit history (`GET /api/{models|datasets}/<id>/commits/<rev>`).
pub fn fetch_hf_commits(id: &str, options: &HfImportOptions) -> Result<Vec<HfCommitInfo>, String> {
    let repo_type = options.repo_type.unwrap_or(HfRepoType::Model);
    if !is_repo_id(id) {
        return Err(format!("hf-commits: invalid {} id \"{id}\"", repo_type.as_str()));
    }
    let endpoint = options
        .endpoint
        .as_deref()
        .unwrap_or(HF_ENDPOINT)
        .trim_end_matches('/')
        .to_string();
    let timeout_ms = options.timeout_ms.unwrap_or(HF_TIMEOUT_MS);
    let rev = options
        .revision
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("main");
    let url = format!(
        "{endpoint}/api/{}s/{}/commits/{}",
        repo_type.as_str(),
        encode_id(id),
        percent_encode(rev)
    );
    let (body, _) = http_get_json(&url, options.token.as_deref(), timeout_ms)?;
    parse_hf_commits(&body)
}

pub fn parse_hf_commits(body: &Value) -> Result<Vec<HfCommitInfo>, String> {
    let Some(arr) = body.as_array() else {
        return Err("hf-commits: expected JSON array".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else { continue };
        let id = obj
            .get("id")
            .or_else(|| obj.get("commit_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        let title = obj
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let created_at = ["createdAt", "date", "created_at"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()).and_then(parse_rfc3339_unix))
            .unwrap_or(0);
        out.push(HfCommitInfo {
            id,
            title,
            created_at,
        });
    }
    Ok(out)
}

/// Minimal civil-date RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) -> Unix seconds parser.
fn parse_rfc3339_unix(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's civil_from_days / days_from_civil algorithm
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}