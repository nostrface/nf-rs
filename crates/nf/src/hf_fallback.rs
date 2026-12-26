//! Seamless Hugging Face Hub upstream fallback, non-LFS Git-OID verification,
//! one-step BEP-47/52 auto-archive (`--publish`), and `nf revisions` parity.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nf_core::hf::{
    fetch_hf_commits, fetch_hf_repo, is_hf_repo_id, merge_hf_tree, parse_hf_commits,
    parse_hf_repo_api, parse_hf_search_results, parse_hf_tree, search_hf_repos, HfCommitInfo,
    HfImport, HfImportOptions, HfRepoType, HfSearchOptions, HF_ENDPOINT,
};
use nf_core::nip35::{
    create_model_event, detect_formats, ModelFile, ModelPublishInput, ModelType, ParsedModelEvent,
    ParsedModelFile, WebSeed,
};
use serde_json::{json, Value};

use crate::args::{flag, has_flag, ParsedArgs};
use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::pledge::{default_config_path, sanitize_model_folder};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::{env_nsec, trusted_authors, write_json_compact, write_json_pretty};

pub fn is_upstream_disabled(args: Option<&ParsedArgs>) -> bool {
    if let Some(a) = args {
        if has_flag(a, "no-upstream") {
            return true;
        }
    }
    if let Ok(v) = std::env::var("NF_NO_UPSTREAM") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes") {
            return true;
        }
    }
    false
}

/// Upstream HF fallback is active unless `--no-upstream` / `NF_NO_UPSTREAM=1` is set.
/// For offline `MockTransport` tests, live calls are suppressed unless `NF_HF_FIXTURE`,
/// `NF_HF_ENDPOINT`, or `--upstream` is explicitly provided.
pub fn can_use_upstream(
    args: Option<&ParsedArgs>,
    transport: Option<&dyn RelayTransport>,
) -> bool {
    if is_upstream_disabled(args) {
        return false;
    }
    if std::env::var("NF_HF_FIXTURE").ok().filter(|s| !s.trim().is_empty()).is_some() {
        return true;
    }
    if std::env::var("NF_HF_ENDPOINT").ok().filter(|s| !s.trim().is_empty()).is_some() {
        return true;
    }
    if args.and_then(|a| flag(a, "upstream")).filter(|s| !s.trim().is_empty()).is_some() {
        return true;
    }
    transport.map(|t| t.allows_live_upstream()).unwrap_or(true)
}

pub fn resolve_upstream_endpoint(args: Option<&ParsedArgs>) -> String {
    if let Some(u) = args
        .and_then(|a| flag(a, "upstream"))
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        return u;
    }
    if let Ok(u) = std::env::var("NF_HF_ENDPOINT") {
        let trimmed = u.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    HF_ENDPOINT.to_string()
}

pub fn resolve_hf_mirrors(args: Option<&ParsedArgs>) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    if let Some(a) = args {
        raw.extend(crate::args::flag_all(a, "hf-mirrors"));
        raw.extend(crate::args::flag_all(a, "hf-mirror"));
    }
    if let Ok(env_val) = std::env::var("NF_HF_MIRRORS") {
        if !env_val.trim().is_empty() {
            raw.push(env_val);
        }
    }
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let m = part.trim().trim_end_matches('/').to_string();
            if (m.starts_with("https://") || m.starts_with("http://")) && !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

pub fn expand_hf_mirror_seeds(seeds: &[WebSeed], mirrors: &[String]) -> Vec<WebSeed> {
    if mirrors.is_empty() || seeds.is_empty() {
        return seeds.to_vec();
    }
    let mut out: Vec<WebSeed> = Vec::new();
    for s in seeds {
        if let Some(rest) = s.url.strip_prefix("https://huggingface.co/") {
            for m in mirrors {
                let rewritten = format!("{}/{rest}", m.trim_end_matches('/'));
                if !out.iter().any(|x| x.url == rewritten) {
                    out.push(WebSeed {
                        url: rewritten,
                        flat: s.flat,
                    });
                }
            }
        }
    }
    for s in seeds {
        if !out.iter().any(|x| x.url == s.url) {
            out.push(s.clone());
        }
    }
    out
}

/// Normalize `org/name`, `datasets/org/name`, `models/org/name`, or a full
/// Hugging Face repository URL into `(clean_id, repo_type, type_explicit)`.
pub fn normalize_hf_target(raw: &str, args: Option<&ParsedArgs>) -> (String, HfRepoType, bool) {
    let s = raw.trim();
    let mut dataset_explicit = false;
    let mut type_explicit = false;
    if let Some(a) = args {
        if has_flag(a, "dataset") {
            dataset_explicit = true;
            type_explicit = true;
        }
        if let Some(t) = flag(a, "type") {
            match t.trim().to_ascii_lowercase().as_str() {
                "dataset" => {
                    dataset_explicit = true;
                    type_explicit = true;
                }
                "model" => {
                    dataset_explicit = false;
                    type_explicit = true;
                }
                _ => {}
            }
        }
    }

    if let Some(after_scheme) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        if let Some((_host, path)) = after_scheme.split_once('/') {
            let clean_path = path.split(['?', '#']).next().unwrap_or("").trim_matches('/');
            let segs: Vec<&str> = clean_path.split('/').filter(|x| !x.is_empty()).collect();
            if segs.len() >= 3 && segs[0] == "datasets" {
                return (format!("{}/{}", segs[1], segs[2]), HfRepoType::Dataset, true);
            }
            if segs.len() >= 3 && segs[0] == "models" {
                return (format!("{}/{}", segs[1], segs[2]), HfRepoType::Model, true);
            }
            if segs.len() >= 2 {
                let rt = if dataset_explicit {
                    HfRepoType::Dataset
                } else {
                    HfRepoType::Model
                };
                return (format!("{}/{}", segs[0], segs[1]), rt, type_explicit);
            }
        }
    }

    if let Some(rest) = s.strip_prefix("datasets/") {
        return (rest.to_string(), HfRepoType::Dataset, true);
    }
    if let Some(rest) = s.strip_prefix("models/") {
        return (rest.to_string(), HfRepoType::Model, true);
    }
    let rt = if dataset_explicit {
        HfRepoType::Dataset
    } else {
        HfRepoType::Model
    };
    (s.to_string(), rt, type_explicit)
}

fn read_hf_fixture_doc() -> Option<Value> {
    let path = std::env::var("NF_HF_FIXTURE").ok()?;
    if path.trim().is_empty() {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Optional inline file bytes from `NF_HF_FIXTURE` (`"files": {"path": "utf8 content"}`),
/// enabling 100% socket-free pull & verification tests in sandboxed environments.
pub fn fixture_inline_file_bytes(file_name: &str) -> Option<Vec<u8>> {
    let doc = read_hf_fixture_doc()?;
    let files = doc.get("files")?.as_object()?;
    let val = files.get(file_name)?;
    if let Some(s) = val.as_str() {
        return Some(s.as_bytes().to_vec());
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for b in arr {
            out.push(b.as_u64()? as u8);
        }
        return Some(out);
    }
    None
}

pub fn fetch_hf_upstream_repo(
    raw_target: &str,
    revision: Option<&str>,
    skip_tree: bool,
    args: Option<&ParsedArgs>,
) -> Result<HfImport, String> {
    let (clean_id, repo_type, type_explicit) = normalize_hf_target(raw_target, args);
    if !is_hf_repo_id(&clean_id) {
        return Err(format!("invalid Hugging Face repo id \"{raw_target}\""));
    }
    let endpoint = resolve_upstream_endpoint(args);

    if let Some(doc) = read_hf_fixture_doc() {
        let repo_obj = doc
            .get("repo")
            .ok_or_else(|| "hf fixture missing 'repo' key".to_string())?;
        let mut imp = parse_hf_repo_api(
            repo_obj,
            &HfImportOptions {
                repo_type: Some(repo_type),
                endpoint: Some(endpoint),
                fallback_id: Some(clean_id.clone()),
                ..Default::default()
            },
        )?;
        if !imp.model_id.eq_ignore_ascii_case(&clean_id) {
            return Err(format!("not found in fixture: {clean_id}"));
        }
        if let Some(rev) = revision {
            if let Some(imp_rev) = &imp.revision {
                if !imp_rev.eq_ignore_ascii_case(rev) && !imp_rev.starts_with(&rev.to_ascii_lowercase()) {
                    return Err(format!("revision {rev} not found in fixture"));
                }
            }
        }
        if !skip_tree {
            if let Some(tree) = doc.get("tree") {
                let files = parse_hf_tree(tree)?;
                imp = merge_hf_tree(imp, files);
            }
        }
        return Ok(imp);
    }

    let token = std::env::var("HF_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HUGGING_FACE_HUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let mut opts = HfImportOptions {
        repo_type: Some(repo_type),
        revision: revision.map(|s| s.to_string()),
        timeout_ms: Some(10_000),
        token,
        endpoint: Some(endpoint),
        skip_tree,
        fallback_id: Some(clean_id.clone()),
    };
    match fetch_hf_repo(&clean_id, &opts) {
        Ok(imp) => Ok(imp),
        Err(e) if !type_explicit && repo_type == HfRepoType::Model && e.contains("HTTP 404") => {
            opts.repo_type = Some(HfRepoType::Dataset);
            fetch_hf_repo(&clean_id, &opts).map_err(|_| e)
        }
        Err(e) => Err(e),
    }
}

pub fn search_hf_upstream_repos(
    query: &str,
    repo_type: HfRepoType,
    limit: usize,
    args: Option<&ParsedArgs>,
) -> Result<Vec<HfImport>, String> {
    let endpoint = resolve_upstream_endpoint(args);
    if let Some(doc) = read_hf_fixture_doc() {
        if let Some(arr) = doc.get("search") {
            let all = parse_hf_search_results(arr, repo_type, &endpoint)?;
            let q = query.trim().to_ascii_lowercase();
            return Ok(all
                .into_iter()
                .filter(|m| {
                    m.model_id.to_ascii_lowercase().contains(&q)
                        || m.title.to_ascii_lowercase().contains(&q)
                })
                .take(limit)
                .collect());
        }
        if let Some(repo_obj) = doc.get("repo") {
            let imp = parse_hf_repo_api(
                repo_obj,
                &HfImportOptions {
                    repo_type: Some(repo_type),
                    endpoint: Some(endpoint),
                    ..Default::default()
                },
            )?;
            let q = query.trim().to_ascii_lowercase();
            if imp.model_id.to_ascii_lowercase().contains(&q)
                || imp.title.to_ascii_lowercase().contains(&q)
            {
                return Ok(vec![imp]);
            }
            return Ok(Vec::new());
        }
    }
    let token = std::env::var("HF_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HUGGING_FACE_HUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    search_hf_repos(
        query,
        &HfSearchOptions {
            repo_type: Some(repo_type),
            limit: Some(limit),
            timeout_ms: Some(10_000),
            token,
            endpoint: Some(endpoint),
        },
    )
}

pub fn fetch_hf_upstream_commits(
    imp: &HfImport,
    args: Option<&ParsedArgs>,
) -> Vec<HfCommitInfo> {
    if let Some(doc) = read_hf_fixture_doc() {
        if let Some(c) = doc.get("commits") {
            if let Ok(parsed) = parse_hf_commits(c) {
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        return imp
            .revision
            .as_ref()
            .map(|r| {
                vec![HfCommitInfo {
                    id: r.clone(),
                    title: String::new(),
                    created_at: 0,
                }]
            })
            .unwrap_or_default();
    }
    let endpoint = resolve_upstream_endpoint(args);
    let token = std::env::var("HF_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HUGGING_FACE_HUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    fetch_hf_commits(
        &imp.model_id,
        &HfImportOptions {
            repo_type: Some(imp.repo_type),
            endpoint: Some(endpoint),
            token,
            timeout_ms: Some(10_000),
            ..Default::default()
        },
    )
    .ok()
    .filter(|v| !v.is_empty())
    .unwrap_or_else(|| {
        imp.revision
            .as_ref()
            .map(|r| {
                vec![HfCommitInfo {
                    id: r.clone(),
                    title: String::new(),
                    created_at: 0,
                }]
            })
            .unwrap_or_default()
    })
}

pub fn hf_synthetic_cache_key(imp: &HfImport) -> String {
    let rev = imp
        .revision
        .as_deref()
        .unwrap_or("main")
        .trim()
        .to_ascii_lowercase();
    let short: String = rev.chars().take(12).collect();
    format!("hf-{}-{}", sanitize_model_folder(&imp.model_id), if short.is_empty() { "main" } else { &short })
}

pub fn hf_import_to_synthetic_event(imp: &HfImport) -> (ParsedModelEvent, HashMap<String, String>) {
    let model_type = match imp.repo_type {
        HfRepoType::Model => ModelType::Model,
        HfRepoType::Dataset => ModelType::Dataset,
    };
    let mut files = Vec::with_capacity(imp.files.len());
    let mut git_oids = HashMap::new();
    let mut total: u64 = 0;
    for f in &imp.files {
        let sz = f.size.unwrap_or(0);
        total = total.saturating_add(sz);
        files.push(ParsedModelFile {
            name: f.name.clone(),
            size: sz,
            sha256: f.sha256.clone(),
            pieces_root: None,
        });
        if f.sha256.is_none() {
            if let Some(oid) = &f.git_oid {
                git_oids.insert(f.name.clone(), oid.to_ascii_lowercase());
            }
        }
    }
    let total_size = imp.total_size.max(total);
    let (web_seeds, web_seed_entries) = match &imp.web_seed {
        Some(ws) if !ws.is_empty() => (
            vec![ws.clone()],
            vec![WebSeed {
                url: ws.clone(),
                flat: true,
            }],
        ),
        _ => (Vec::new(), Vec::new()),
    };
    let dummy_event = nf_core::event::Event {
        id: String::new(),
        pubkey: String::new(),
        created_at: 0,
        kind: 2003,
        tags: Vec::new(),
        content: String::new(),
        sig: String::new(),
    };
    let ev = ParsedModelEvent {
        event: dummy_event,
        title: imp.title.clone(),
        model_id: imp.model_id.clone(),
        info_hash_hex: String::new(),
        info_hash_v2: None,
        oap_content_id: None,
        claimed_oap_content_id: None,
        model_type,
        revision: imp.revision.clone(),
        upstream: (!imp.upstream.is_empty()).then(|| imp.upstream.clone()),
        formats: imp.formats.clone(),
        total_size,
        trackers: Vec::new(),
        license: imp.license.clone(),
        architecture: imp.architecture.clone(),
        quantization: None,
        params: imp.params.clone(),
        base_model: None,
        files,
        web_seeds,
        web_seed_entries,
        ipfs_cids: Vec::new(),
        categories: imp.tags.clone(),
        description: String::new(),
    };
    (ev, git_oids)
}

pub fn git_blob_oid_bytes(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", data.len()));
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_local_non_lfs_file(
    dest: &Path,
    expected_size: u64,
    expected_git_oid: Option<&str>,
) -> Option<String> {
    use sha1::{Digest as _, Sha1};
    use sha2::Sha256;

    let meta = std::fs::metadata(dest).ok()?;
    if !meta.is_file() || meta.len() != expected_size {
        return None;
    }
    let mut f = std::fs::File::open(dest).ok()?;
    let mut git_h = Sha1::new();
    git_h.update(format!("blob {}\0", meta.len()));
    let mut sha_h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        git_h.update(&buf[..n]);
        sha_h.update(&buf[..n]);
        total += n as u64;
    }
    if total != expected_size {
        return None;
    }
    if let Some(want) = expected_git_oid.filter(|s| !s.is_empty()) {
        let got: String = git_h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !got.eq_ignore_ascii_case(want) {
            return None;
        }
    }
    Some(hex::encode(sha_h.finalize()))
}

pub fn download_and_verify_hf_non_lfs_file(
    file_name: &str,
    expected_size: u64,
    expected_git_oid: Option<&str>,
    seeds: &[WebSeed],
    dir: &Path,
) -> Value {
    use sha1::{Digest as _, Sha1};
    use sha2::Sha256;

    let Some(dest) = crate::download::safe_join(dir, file_name) else {
        return json!({
            "name": file_name,
            "status": "missing",
            "expected": expected_git_oid,
            "error": "unsafe path in upstream repo",
        });
    };

    if let Some(actual_sha) = verify_local_non_lfs_file(&dest, expected_size, expected_git_oid) {
        let exp = expected_git_oid.unwrap_or(actual_sha.as_str());
        return json!({
            "name": file_name,
            "status": "verified",
            "size": expected_size,
            "expected": exp,
            "actual": actual_sha,
            "url": Value::Null,
            "source": "cache",
        });
    }

    if let Some(parent) = dest.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return json!({
                "name": file_name,
                "status": "missing",
                "expected": expected_git_oid,
                "error": e.to_string(),
            });
        }
    }

    let mut part_os = dest.as_os_str().to_os_string();
    part_os.push(".part");
    let part = PathBuf::from(part_os);

    // Offline fixture inline file support (socket-free testing).
    if let Some(inline_bytes) = fixture_inline_file_bytes(file_name) {
        let written = inline_bytes.len() as u64;
        let size_ok = expected_size == 0 || written == expected_size;
        let oid_ok = match expected_git_oid.filter(|s| !s.is_empty()) {
            Some(want) => git_blob_oid_bytes(&inline_bytes).eq_ignore_ascii_case(want),
            None => true,
        };
        if !size_ok || !oid_ok {
            let _ = std::fs::remove_file(&part);
            return json!({
                "name": file_name,
                "status": "tampered",
                "size": written,
                "expected": expected_git_oid,
                "error": "upstream non-LFS file failed git-blob SHA-1 / size verification",
            });
        }
        if let Err(e) = std::fs::write(&part, &inline_bytes)
            .and_then(|_| crate::util::atomic_rename_retry(&part, &dest))
        {
            let _ = std::fs::remove_file(&part);
            return json!({
                "name": file_name,
                "status": "missing",
                "expected": expected_git_oid,
                "error": e.to_string(),
            });
        }
        let actual_sha = crate::util::sha256_hex_bytes(&inline_bytes);
        let exp = expected_git_oid.unwrap_or(actual_sha.as_str());
        return json!({
            "name": file_name,
            "status": "verified",
            "size": written,
            "expected": exp,
            "actual": actual_sha,
            "url": seeds.first().map(|w| format!("{}{}", w.url, file_name)),
            "source": "http",
        });
    }

    let candidates: Vec<String> = seeds
        .iter()
        .flat_map(|w| crate::download::web_seed_file_urls(w, file_name, None))
        .collect();
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let hf_tok = std::env::var("HF_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HUGGING_FACE_HUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    let mut last_error: Option<String> = None;
    let mut last_tampered: Option<(String, u64)> = None;

    for url in candidates {
        let mut req = agent
            .get(&url)
            .header("Accept", "*/*")
            .header("User-Agent", crate::update::USER_AGENT);
        if crate::download::is_hf_host(&url) {
            if let Some(ref tok) = hf_tok {
                req = req.header("Authorization", &format!("Bearer {tok}"));
            }
        }
        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                last_error = Some(format!("http GET {url}: {e}"));
                continue;
            }
        };
        let st = resp.status().as_u16();
        if !(200..300).contains(&st) {
            last_error = Some(format!("HTTP {st} for {url}"));
            continue;
        }
        let mut out_f = match std::fs::File::create(&part) {
            Ok(f) => f,
            Err(e) => {
                last_error = Some(e.to_string());
                continue;
            }
        };
        let mut sha_h = Sha256::new();
        let mut reader = resp.body_mut().as_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut written: u64 = 0;
        let mut io_err: Option<String> = None;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = out_f.write_all(&buf[..n]) {
                        io_err = Some(e.to_string());
                        break;
                    }
                    sha_h.update(&buf[..n]);
                    written += n as u64;
                }
                Err(e) => {
                    io_err = Some(e.to_string());
                    break;
                }
            }
        }
        let _ = out_f.flush();
        drop(out_f);
        if let Some(e) = io_err {
            let _ = std::fs::remove_file(&part);
            last_error = Some(e);
            continue;
        }

        let size_ok = expected_size == 0 || written == expected_size;
        let mut oid_ok = true;
        if size_ok {
            if let Some(want) = expected_git_oid.filter(|s| !s.is_empty()) {
                match std::fs::File::open(&part) {
                    Ok(mut pf) => {
                        let mut git_h = Sha1::new();
                        git_h.update(format!("blob {written}\0"));
                        let mut rbuf = [0u8; 64 * 1024];
                        loop {
                            match pf.read(&mut rbuf) {
                                Ok(0) => break,
                                Ok(n) => git_h.update(&rbuf[..n]),
                                Err(_) => {
                                    oid_ok = false;
                                    break;
                                }
                            }
                        }
                        let got: String = git_h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        if !got.eq_ignore_ascii_case(want) {
                            oid_ok = false;
                        }
                    }
                    Err(_) => oid_ok = false,
                }
            }
        }
        if !size_ok || !oid_ok {
            let _ = std::fs::remove_file(&part);
            last_tampered = Some((url, written));
            continue;
        }

        if let Err(e) = crate::util::atomic_rename_retry(&part, &dest) {
            let _ = std::fs::remove_file(&part);
            last_error = Some(e.to_string());
            continue;
        }
        let actual_sha = hex::encode(sha_h.finalize());
        let exp = expected_git_oid.unwrap_or(actual_sha.as_str());
        return json!({
            "name": file_name,
            "status": "verified",
            "size": written,
            "expected": exp,
            "actual": actual_sha,
            "url": url,
            "source": "http",
        });
    }

    if let Some((url, sz)) = last_tampered {
        return json!({
            "name": file_name,
            "status": "tampered",
            "size": sz,
            "expected": expected_git_oid,
            "url": url,
            "error": "upstream non-LFS file failed git-blob SHA-1 / size verification",
        });
    }
    json!({
        "name": file_name,
        "status": "missing",
        "expected": expected_git_oid,
        "error": last_error,
    })
}

/// Resolve a Nostr secret key for `nf pull --publish`, `nf run --publish`, or `nf seed --publish`:
/// explicit `--nsec` > `NF_NSEC`/`OW_NSEC` > saved `~/.config/nostrface/nkey`.
pub fn resolve_auto_archive_secret_key(explicit_nsec: Option<&str>) -> Result<[u8; 32], String> {
    if let Some(raw) = explicit_nsec.map(str::trim).filter(|s| !s.is_empty()) {
        return decode_secret_key(raw);
    }
    if let Some(env_val) = env_nsec() {
        if !env_val.trim().is_empty() {
            return decode_secret_key(&env_val);
        }
    }
    let cfg_path = default_config_path(None);
    let nkey_path = cfg_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("nkey");
    if let Ok(raw) = std::fs::read_to_string(&nkey_path) {
        if let Ok(sk) = decode_secret_key(&raw) {
            return Ok(sk);
        }
    }
    Err("--publish requires a Nostr key (--nsec nsec1..., NF_NSEC env, or generate one in `nf ui`)".to_string())
}

fn walk_regular_files_sorted(
    root: &Path,
    cur: &Path,
    ancestors: &mut std::collections::HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf, u64)>,
) -> std::io::Result<()> {
    let entries = std::fs::read_dir(cur)?;
    let root_name = root.file_name().and_then(|s| s.to_str()).unwrap_or("");
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let fname_str = fname.to_string_lossy();
        if matches!(
            fname_str.as_ref(),
            ".git" | ".pad" | ".huggingface" | ".cache" | "__pycache__"
        ) {
            continue;
        }
        let p = ent.path();
        let rel = match p.strip_prefix(root) {
            Ok(r) => r
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(os) => Some(os.to_string_lossy().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/"),
            Err(_) => continue,
        };
        if rel.is_empty() || nf_core::oap::should_exclude_oap_path(&rel) {
            continue;
        }
        let Ok(st) = std::fs::metadata(&p) else { continue };
        if st.is_dir() {
            if let Ok(canon) = std::fs::canonicalize(&p) {
                if !ancestors.insert(canon.clone()) {
                    continue;
                }
                walk_regular_files_sorted(root, &p, ancestors, out)?;
                ancestors.remove(&canon);
            }
        } else if st.is_file() {
            if rel == format!("{root_name}.torrent")
                || rel.ends_with(".torrent.part")
                || rel.ends_with(".part")
                || rel.ends_with(".part.chunks")
            {
                continue;
            }
            out.push((rel, p, st.len()));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn pack_and_optionally_publish_hf_dir(
    dir: &Path,
    imp: &HfImport,
    relays: &[String],
    extra_trackers: &[String],
    no_default_trackers: bool,
    publish: bool,
    explicit_nsec: Option<&str>,
    transport: &dyn RelayTransport,
) -> Result<
    (
        nf_core::hybrid::HybridTorrent,
        PathBuf,
        Option<nf_core::event::Event>,
        Option<Value>,
    ),
    String,
> {
    let sk = if publish {
        Some(resolve_auto_archive_secret_key(explicit_nsec)?)
    } else {
        None
    };

    let mut walked = Vec::new();
    let mut ancestors: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    if let Ok(canon_dir) = std::fs::canonicalize(dir) {
        ancestors.insert(canon_dir);
    }
    walk_regular_files_sorted(dir, dir, &mut ancestors, &mut walked)
        .map_err(|e| format!("walk {}: {e}", dir.display()))?;
    walked.sort_by(|a, b| nf_core::hybrid::compare_torrent_paths(&a.0, &b.0));
    if walked.is_empty() {
        return Err(format!("no verified files in {} to pack", dir.display()));
    }

    let mut total_size: u64 = 0;
    let mut sources = Vec::with_capacity(walked.len());
    for (rel, abs, sz) in &walked {
        total_size += *sz;
        sources.push(nf_core::hybrid::HybridFileSource {
            path: rel.clone(),
            source: nf_core::hybrid::FileSource::Path(abs.clone()),
            length: Some(*sz as usize),
        });
    }

    let name = dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && s != ".")
        .unwrap_or_else(|| sanitize_model_folder(&imp.model_id));

    let mut trackers: Vec<String> = Vec::new();
    for t in extra_trackers {
        let s = t.trim();
        if !s.is_empty() && !trackers.iter().any(|x| x == s) {
            trackers.push(s.to_string());
        }
    }
    if !no_default_trackers {
        for t in nf_core::trackers::DEFAULT_TRACKERS {
            if !trackers.iter().any(|x| x == t) {
                trackers.push(t.to_string());
            }
        }
    }

    let piece_length = nf_core::hybrid::suggest_piece_length(total_size as usize);
    let torrent = nf_core::hybrid::create_hybrid_torrent(&nf_core::hybrid::HybridTorrentOptions {
        name: name.clone(),
        files: sources,
        piece_length,
        trackers: trackers.clone(),
        url_list: Vec::new(),
        comment: Some(format!("NostrFace archive {}", imp.model_id)),
        created_by: Some(format!("nf-cli/{}", crate::update::VERSION)),
        creation_date: nf_core::hybrid::CreationDate::Now,
        private: false,
        pad_last_file: true,
        sha256: true,
        ..Default::default()
    })?;

    let torrent_path = dir.join(format!("{name}.torrent"));
    std::fs::write(&torrent_path, &torrent.torrent)
        .map_err(|e| format!("write {}: {e}", torrent_path.display()))?;

    let Some(secret) = sk else {
        return Ok((torrent, torrent_path, None, None));
    };

    let model_type = match imp.repo_type {
        HfRepoType::Model => ModelType::Model,
        HfRepoType::Dataset => ModelType::Dataset,
    };
    let file_names: Vec<String> = torrent.files.iter().map(|f| f.path.clone()).collect();
    let formats = if imp.formats.is_empty() {
        detect_formats(&file_names, model_type)
    } else {
        imp.formats.clone()
    };
    let flat_web_seeds = imp
        .web_seed
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.clone()])
        .unwrap_or_default();

    let event = create_model_event(
        &ModelPublishInput {
            title: if imp.title.is_empty() {
                imp.model_id.clone()
            } else {
                imp.title.clone()
            },
            model_id: imp.model_id.clone(),
            info_hash_hex: torrent.info_hash_v1.clone(),
            info_hash_v2_hex: Some(torrent.info_hash_v2.clone()),
            model_type: Some(model_type),
            revision: imp.revision.clone(),
            upstream: (!imp.upstream.is_empty()).then(|| imp.upstream.clone()),
            formats,
            total_size: Some(total_size),
            trackers,
            license: imp.license.clone(),
            architecture: imp.architecture.clone(),
            quantization: None,
            params: imp.params.clone(),
            files: torrent
                .files
                .iter()
                .map(|f| ModelFile {
                    name: f.path.clone(),
                    size: f.length as u64,
                    sha256: f.sha256.clone(),
                    pieces_root: f.pieces_root.clone(),
                })
                .collect(),
            web_seeds: Vec::new(),
            flat_web_seeds,
            ipfs_cids: Vec::new(),
            categories: Vec::new(),
            description: None,
            seeders: Some(1),
            leechers: Some(0),
            created_at: None,
        },
        &secret,
    )?;

    let pub_json = if relays.is_empty() {
        json!({"skipped": true})
    } else {
        let res = transport.publish(relays, 30_000, &event)?;
        json!({
            "accepted": res.accepted,
            "acceptedBy": res.accepted_by,
            "rejectedBy": res.rejected_by,
        })
    };
    Ok((torrent, torrent_path, Some(event), Some(pub_json)))
}

// ---------------------------------------------------------------------------
// `nf revisions <org/model>` — parity with nf-go revisions.go + HF fallback
// ---------------------------------------------------------------------------

fn revision_key_of(m: &ParsedModelEvent) -> String {
    let rev = m.revision.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    if !rev.is_empty() && rev != "main" && rev != "master" {
        return rev;
    }
    m.info_hash_hex.trim().to_ascii_lowercase()
}

pub fn build_revision_list(events: &[ParsedModelEvent]) -> Vec<Value> {
    let mut by_key: HashMap<String, (ParsedModelEvent, i64)> = HashMap::new();
    for ev in events {
        if ev.info_hash_hex.is_empty() {
            continue;
        }
        let key = revision_key_of(ev);
        match by_key.get_mut(&key) {
            None => {
                by_key.insert(key, (ev.clone(), ev.event.created_at));
            }
            Some((cur, first_seen)) => {
                if ev.event.created_at < *first_seen {
                    *first_seen = ev.event.created_at;
                }
                if ev.event.created_at > cur.event.created_at {
                    *cur = ev.clone();
                }
            }
        }
    }
    let mut items: Vec<(String, ParsedModelEvent, i64)> = by_key
        .into_iter()
        .map(|(k, (ev, fs))| (k, ev, fs))
        .collect();
    items.sort_by(|a, b| {
        b.1.event
            .created_at
            .cmp(&a.1.event.created_at)
            .then_with(|| b.2.cmp(&a.2))
    });
    let total = items.len();
    items
        .into_iter()
        .enumerate()
        .map(|(idx, (k, m, first_seen))| {
            let short: String = k.chars().take(10).collect();
            let mut obj = serde_json::Map::new();
            obj.insert("key".into(), json!(k));
            obj.insert("short".into(), json!(short));
            if let Some(r) = &m.revision {
                if !r.is_empty() {
                    obj.insert("revision".into(), json!(r));
                }
            }
            obj.insert("infoHash".into(), json!(m.info_hash_hex));
            if let Some(v2) = &m.info_hash_v2 {
                if !v2.is_empty() {
                    obj.insert("infoHashV2".into(), json!(v2));
                }
            }
            obj.insert("totalSize".into(), json!(m.total_size));
            obj.insert("files".into(), json!(m.files.len()));
            obj.insert("firstSeen".into(), json!(first_seen));
            obj.insert("createdAt".into(), json!(m.event.created_at));
            obj.insert("pubkey".into(), json!(m.event.pubkey));
            obj.insert("eventId".into(), json!(m.event.id));
            obj.insert("isLatest".into(), json!(idx == 0));
            obj.insert("isGenesis".into(), json!(idx + 1 == total));
            Value::Object(obj)
        })
        .collect()
}

pub fn run_revisions(
    args: &ParsedArgs,
    relays: &[String],
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let Some(raw_target) = args.positional.first() else {
        return Err(crate::usage::usage().into());
    };
    let (clean_id, _, _) = normalize_hf_target(raw_target, Some(args));
    let model_id = if clean_id.is_empty() {
        raw_target.clone()
    } else {
        clean_id
    };
    let authors = trusted_authors(args);
    let author_set: std::collections::HashSet<String> = authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();

    let (events, relay_err) = if relays.is_empty() {
        (Vec::new(), None)
    } else {
        match query_model_events(transport, relays, json!({"#d": [&model_id]}), 30_000) {
            Ok(evs) => (evs, None),
            Err(e) => (Vec::new(), Some(e)),
        }
    };

    if let Some(ref e) = relay_err {
        if !can_use_upstream(Some(args), Some(transport)) || !authors.is_empty() {
            return Err(e.clone().into());
        }
    }

    let filtered: Vec<ParsedModelEvent> = events
        .into_iter()
        .filter(|ev| {
            ev.model_id.eq_ignore_ascii_case(&model_id)
                && (author_set.is_empty()
                    || author_set.contains(&ev.event.pubkey.to_ascii_lowercase()))
        })
        .collect();

    let revs = build_revision_list(&filtered);
    if revs.is_empty() {
        if can_use_upstream(Some(args), Some(transport)) && authors.is_empty() {
            if let Ok(imp) = fetch_hf_upstream_repo(raw_target, None, true, Some(args)) {
                let commits = fetch_hf_upstream_commits(&imp, Some(args));
                if !commits.is_empty() {
                    let total = commits.len();
                    let hf_revs: Vec<Value> = commits
                        .into_iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            let short: String = c.id.chars().take(10).collect();
                            let is_head = idx == 0 || imp.revision.as_deref() == Some(c.id.as_str());
                            let mut obj = serde_json::Map::new();
                            obj.insert("key".into(), json!(c.id));
                            obj.insert("short".into(), json!(short));
                            obj.insert("revision".into(), json!(c.id));
                            if !c.title.is_empty() {
                                obj.insert("title".into(), json!(c.title));
                            }
                            obj.insert("infoHash".into(), json!(""));
                            obj.insert("totalSize".into(), json!(if is_head { imp.total_size } else { 0 }));
                            obj.insert("files".into(), json!(if is_head { imp.files.len() } else { 0 }));
                            obj.insert("firstSeen".into(), json!(c.created_at));
                            obj.insert("createdAt".into(), json!(c.created_at));
                            obj.insert("pubkey".into(), json!(""));
                            obj.insert("eventId".into(), json!(""));
                            obj.insert("isLatest".into(), json!(idx == 0));
                            obj.insert("isGenesis".into(), json!(idx + 1 == total));
                            Value::Object(obj)
                        })
                        .collect();
                    write_json_pretty(
                        out,
                        &json!({
                            "ok": true,
                            "archived": false,
                            "source": "huggingface.co",
                            "modelId": imp.model_id,
                            "total": total,
                            "revisions": hf_revs,
                        }),
                    );
                    return Ok(0);
                }
            }
        }
        if let Some(e) = relay_err {
            return Err(e.into());
        }
        write_json_compact(
            out,
            &json!({
                "ok": false,
                "modelId": model_id,
                "error": format!("no kind-2003 revisions found for {model_id}"),
            }),
        );
        return Ok(1);
    }

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "modelId": model_id,
            "total": revs.len(),
            "revisions": revs,
        }),
    );
    Ok(0)
}
