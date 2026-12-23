//! `nf import` — parity of apps/cli/src/import.ts (dry-run + real-run JSON).
//! The openface catalog is read from a local `--file` JSONL fixture (offline);
//! the real run publishes via the injected transport. PirateFace catalog
//! fetching is deferred (no public network in this build).

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::time::Duration;

use serde_json::{json, Value};

use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::relay::RelayTransport;
use crate::util::{env_nsec, env_relays, write_json_pretty};

pub const SIXTYFIVE29_REGISTRY_BASE: &str =
    "https://raw.githubusercontent.com/6529-Collections/6529-ai/main/pins/registry";
pub const IMPORT_TIMEOUT_MS: u64 = 20_000;

pub struct ImportInput {
    pub source: String,
    pub repos: Vec<String>,
    pub limit: Option<u64>,
    pub model_type: Option<String>,
    pub min_seeders: Option<u64>,
    pub with_health: bool,
    pub scrape: bool,
    pub scrape_timeout_ms: Option<u64>,
    pub dry_run: bool,
    pub force: bool,
    pub file: Option<String>,
    pub url: Option<String>,
    pub relays: Vec<String>,
    pub nsec: Option<String>,
}

/// ImportedRecord — mirrors import.ts:32-38.
#[derive(Clone)]
pub struct ImportedRecord {
    pub source: String,
    pub input: nf_core::nip35::ModelPublishInput,
    pub upstream_seeders: Option<i64>,
    pub upstream_leechers: Option<i64>,
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn title_from_repo_id(repo_id: &str) -> String {
    let parts: Vec<&str> = repo_id.split('/').collect();
    if parts.len() >= 2 {
        parts[1..].join("/")
    } else {
        repo_id.to_string()
    }
}

fn is_flat_hf_web_seed(url: &str) -> bool {
    let lower = url.to_lowercase();
    (lower.starts_with("http://huggingface.co/") || lower.starts_with("https://huggingface.co/"))
        && lower.contains("/resolve/")
}

/// parseOpenFaceEntry (import.ts:157-262): one JSONL catalog line.
pub fn parse_openface_entry(raw: &Value) -> Option<ImportedRecord> {
    let entry = raw.as_object()?;
    let m = entry
        .get("manifest")
        .and_then(|v| v.as_object())
        .unwrap_or(entry);

    let repo_id = m.get("repo_id").and_then(|v| v.as_str())?.trim();
    if repo_id.is_empty() {
        return None;
    }
    let info_hash_v1 = m.get("infohash_v1").and_then(|v| v.as_str())?;
    if !is_hex40(info_hash_v1) {
        return None;
    }
    let is_dataset = m.get("repo_type").and_then(|v| v.as_str()) == Some("dataset");
    let model_type = if is_dataset {
        nf_core::nip35::ModelType::Dataset
    } else {
        nf_core::nip35::ModelType::Model
    };

    // files
    let mut files: Vec<nf_core::nip35::ModelFile> = Vec::new();
    let mut file_names: Vec<String> = Vec::new();
    let mut total_size: u64 = 0;
    if let Some(arr) = m.get("files").and_then(|v| v.as_array()) {
        for f in arr {
            let Some(name) = f.get("path").and_then(|v| v.as_str()) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let size = f.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            total_size += size;
            let sha256 = f
                .get("sha256")
                .and_then(|v| v.as_str())
                .filter(|s| is_hex64(s))
                .map(|s| s.to_lowercase());
            let pieces_root = f
                .get("pieces_root")
                .and_then(|v| v.as_str())
                .filter(|s| is_hex64(s))
                .map(|s| s.to_lowercase());
            files.push(nf_core::nip35::ModelFile {
                name: name.to_string(),
                size,
                sha256,
                pieces_root,
            });
            file_names.push(name.to_string());
        }
    }

    // web seeds: split flat (HF resolve) vs BEP-19
    let mut web_seeds: Vec<String> = Vec::new();
    let mut flat_web_seeds: Vec<String> = Vec::new();
    if let Some(arr) = m.get("webseeds").and_then(|v| v.as_array()) {
        for u in arr {
            if let Some(s) = u.as_str() {
                if is_flat_hf_web_seed(s) {
                    flat_web_seeds.push(s.to_string());
                } else {
                    web_seeds.push(s.to_string());
                }
            }
        }
    }

    let trackers: Vec<String> = m
        .get("trackers")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str())
                .filter(|t| !t.trim().is_empty())
                .map(|t| t.to_string())
                .collect()
        })
        .unwrap_or_default();

    let raw_tags: Vec<String> = m
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|t| t.as_str()).map(|t| t.to_string()).collect())
        .unwrap_or_default();

    // categories: openface + tag-derived (max 8)
    let mut categories: Vec<String> = vec!["openface".to_string()];
    for t in &raw_tags {
        if categories.len() >= 8 {
            break;
        }
        let lower = t.to_lowercase();
        if lower.starts_with("license:")
            || lower.starts_with("region:")
            || lower.starts_with("base_model:")
            || lower.starts_with("size_categories:")
            || lower.starts_with("arxiv:")
            || lower.starts_with("endpoints:")
            || lower.starts_with("autotrain:")
        {
            continue;
        }
        let cleaned = t
            .trim_start_matches("task_categories:")
            .trim_start_matches("modality:")
            .trim_start_matches("library:")
            .trim();
        if !cleaned.is_empty() && cleaned.len() <= 32 {
            categories.push(cleaned.to_string());
        }
    }

    let formats = nf_core::nip35::detect_formats(&file_names, model_type);

    let total_size_final = match m.get("total_size_bytes").and_then(|v| v.as_u64()) {
        Some(v) if v > 0 => v,
        _ => total_size,
    };

    let seeders = entry
        .get("seeder_count")
        .and_then(|v| v.as_i64())
        .filter(|v| *v >= 0);
    let leechers = entry
        .get("tracker_leechers")
        .and_then(|v| v.as_i64())
        .filter(|v| *v >= 0);

    let revision = m
        .get("revision")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let upstream = m
        .get("upstream_url")
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        .map(|s| s.to_string());
    let license = m
        .get("license")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let info_hash_v2 = m
        .get("infohash_v2")
        .and_then(|v| v.as_str())
        .filter(|s| is_hex64(s))
        .map(|s| s.to_lowercase());

    let input = nf_core::nip35::ModelPublishInput {
        title: title_from_repo_id(repo_id),
        model_id: repo_id.to_string(),
        info_hash_hex: info_hash_v1.to_lowercase(),
        info_hash_v2_hex: info_hash_v2,
        model_type: Some(model_type),
        revision,
        upstream,
        license,
        architecture: None,
        quantization: None,
        params: None,
        formats,
        total_size: if total_size_final > 0 {
            Some(total_size_final)
        } else {
            None
        },
        files,
        trackers,
        web_seeds,
        flat_web_seeds,
        ipfs_cids: vec![],
        categories,
        description: Some(format!(
            "Imported from OpenFace permanent archive."
        )),
        seeders,
        leechers,
        created_at: None,
    };

    Some(ImportedRecord {
        source: "openface".to_string(),
        input,
        upstream_seeders: seeders,
        upstream_leechers: leechers,
    })
}

/// fetchOpenFaceRecords (import.ts:274-300): read a local JSONL file.
pub fn fetch_openface_records(file: &str) -> Vec<ImportedRecord> {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out: Vec<ImportedRecord> = Vec::new();
    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(rec) = parse_openface_entry(&v) {
                out.push(rec);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 6529-Collections/6529-ai IPFS pin enrichment
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin6529Record {
    pub name: String,
    pub files_cid: String,
    pub hf_repo: Option<String>,
    pub hf_revision: Option<String>,
    pub file_sha256s: Vec<String>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Pin6529Match {
    pub event: nf_core::nip35::ParsedModelEvent,
    pub pin: Pin6529Record,
    pub matched_by: &'static str,
}

fn is_weight_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".safetensors",
        ".gguf",
        ".bin",
        ".pt",
        ".pth",
        ".onnx",
        ".msgpack",
        ".h5",
        ".parquet",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn encode_uri_component_6529(s: &str) -> String {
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

pub fn parse_6529_manifest(
    name: &str,
    files_cid: &str,
    raw: &Value,
    total_bytes: u64,
) -> Option<Pin6529Record> {
    if !nf_core::nip35::is_valid_ipfs_cid(files_cid) {
        return None;
    }
    let files = raw
        .get("files")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    let mut hf_repo: Option<String> = None;
    let mut hf_revision: Option<String> = None;
    let mut sha_vec: Vec<String> = Vec::new();
    let mut sha_seen: HashSet<String> = HashSet::new();
    let mut bytes_sum: u64 = 0;

    for f in files {
        let Some(fo) = f.as_object() else { continue };
        if let Some(b) = fo.get("bytes").and_then(|v| v.as_u64()) {
            bytes_sum = bytes_sum.saturating_add(b);
        }
        let fpath = fo.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let role = fo.get("role").and_then(|v| v.as_str()).unwrap_or("");
        let is_weight = role == "weights" || is_weight_file(fpath);
        if is_weight {
            if let Some(sha) = fo.get("sha256").and_then(|v| v.as_str()) {
                if is_hex64(sha) {
                    let lower = sha.to_lowercase();
                    if sha_seen.insert(lower.clone()) {
                        sha_vec.push(lower);
                    }
                }
            }
        }
        if let Some(src) = fo.get("source").and_then(|v| v.as_object()) {
            if let Some(repo) = src.get("repo").and_then(|v| v.as_str()) {
                if repo.contains('/') && (role == "weights" || hf_repo.is_none()) {
                    hf_repo = Some(repo.to_string());
                    if let Some(rev) = src
                        .get("revision")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        hf_revision = Some(rev.to_string());
                    }
                }
            }
        }
    }

    Some(Pin6529Record {
        name: name.to_string(),
        files_cid: files_cid.trim().to_string(),
        hf_repo,
        hf_revision,
        file_sha256s: sha_vec,
        total_bytes: if total_bytes > 0 { total_bytes } else { bytes_sum },
    })
}

fn http_get_json_6529(url: &str, timeout_ms: u64) -> Result<Value, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(timeout_ms)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut resp = agent
        .get(url)
        .header("Accept", "application/json")
        .header("User-Agent", crate::update::USER_AGENT)
        .call()
        .map_err(|e| format!("http GET {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!("HTTP {status} for {url}"));
    }
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("read {url}: {e}"))?;
    serde_json::from_str(&body).map_err(|e| format!("parse JSON {url}: {e}"))
}

pub fn fetch_6529_pins(
    base_url: Option<&str>,
    file: Option<&str>,
    limit: Option<usize>,
    timeout_ms: u64,
) -> Res<Vec<Pin6529Record>> {
    let cap = limit.unwrap_or(300);

    if let Some(path) = file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("import 6529: read fixture {path}: {e}"))?;
        let raw: Value = serde_json::from_str(&text)
            .map_err(|e| format!("import 6529: parse fixture {path}: {e}"))?;
        let mut out: Vec<Pin6529Record> = Vec::new();
        if let Some(models) = raw.get("models").and_then(|v| v.as_array()) {
            let manifests = raw.get("manifests").and_then(|v| v.as_object());
            for m in models.iter().take(cap) {
                let Some(name) = m.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(cid) = m.get("filesCid").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !nf_core::nip35::is_valid_ipfs_cid(cid) {
                    continue;
                }
                let total_bytes = m.get("totalBytes").and_then(|v| v.as_u64()).unwrap_or(0);
                if let Some(manifest) = manifests.and_then(|map| map.get(name)) {
                    if let Some(rec) = parse_6529_manifest(name, cid, manifest, total_bytes) {
                        out.push(rec);
                    }
                }
            }
        }
        return Ok(out);
    }

    let base = base_url
        .unwrap_or(SIXTYFIVE29_REGISTRY_BASE)
        .trim_end_matches('/');
    let idx = http_get_json_6529(&format!("{base}/index.json"), timeout_ms)
        .map_err(|e| format!("6529 index: {e}"))?;
    let entries = idx
        .get("models")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    let mut out: Vec<Pin6529Record> = Vec::new();
    for m in entries {
        if out.len() >= cap {
            break;
        }
        let Some(name) = m.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(cid) = m.get("filesCid").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.is_empty() || !nf_core::nip35::is_valid_ipfs_cid(cid) {
            continue;
        }
        let total_bytes = m.get("totalBytes").and_then(|v| v.as_u64()).unwrap_or(0);
        let url = format!("{base}/manifests/{}.json", encode_uri_component_6529(name));
        if let Ok(manifest) = http_get_json_6529(&url, timeout_ms) {
            if let Some(rec) = parse_6529_manifest(name, cid, &manifest, total_bytes) {
                out.push(rec);
            }
        }
    }
    Ok(out)
}

/// Strictly match relay `kind:2003` events against 6529-ai IPFS pins:
///   1. Exact `repo@revision` match (both must be present on pin and event), OR
///   2. Full weight-shard SHA-256 match (EVERY weight shard >= 1 MiB of the event
///      must be present in `pin.file_sha256s` so fine-tunes sharing one frozen
///      shard never get cross-tagged).
pub fn match_6529_pins(
    events: &[nf_core::nip35::ParsedModelEvent],
    pins: &[Pin6529Record],
) -> Vec<Pin6529Match> {
    let mut latest_by_hash: HashMap<String, &nf_core::nip35::ParsedModelEvent> = HashMap::new();
    for ev in events {
        let k = ev.info_hash_hex.to_lowercase();
        match latest_by_hash.get(&k) {
            Some(prev) if prev.event.created_at >= ev.event.created_at => {}
            _ => {
                latest_by_hash.insert(k, ev);
            }
        }
    }

    let mut by_repo_rev: HashMap<String, Vec<&nf_core::nip35::ParsedModelEvent>> = HashMap::new();
    let mut weight_shas_by_event: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_first_weight_sha: HashMap<String, Vec<&nf_core::nip35::ParsedModelEvent>> =
        HashMap::new();

    // Deterministic iteration order by infohash
    let mut latest_vals: Vec<&nf_core::nip35::ParsedModelEvent> =
        latest_by_hash.into_values().collect();
    latest_vals.sort_by(|a, b| a.info_hash_hex.cmp(&b.info_hash_hex));

    for ev in latest_vals {
        if let Some(rev) = &ev.revision {
            let key = format!("{}@{}", ev.model_id.to_lowercase(), rev.to_lowercase());
            by_repo_rev.entry(key).or_default().push(ev);
        }
        let w_shas: Vec<String> = ev
            .files
            .iter()
            .filter(|f| f.sha256.is_some() && f.size >= 1024 * 1024 && is_weight_file(&f.name))
            .filter_map(|f| f.sha256.as_ref().map(|s| s.to_lowercase()))
            .collect();
        if !w_shas.is_empty() {
            let first = w_shas[0].clone();
            weight_shas_by_event.insert(ev.info_hash_hex.clone(), w_shas);
            by_first_weight_sha.entry(first).or_default().push(ev);
        }
    }

    let mut matches: Vec<Pin6529Match> = Vec::new();
    let mut seen_pair: HashSet<String> = HashSet::new();

    for pin in pins {
        if let (Some(repo), Some(rev)) = (&pin.hf_repo, &pin.hf_revision) {
            let key = format!("{}@{}", repo.to_lowercase(), rev.to_lowercase());
            if let Some(hits) = by_repo_rev.get(&key) {
                for ev in hits {
                    let pk = format!("{}:{}", ev.info_hash_hex, pin.files_cid);
                    if seen_pair.insert(pk) {
                        matches.push(Pin6529Match {
                            event: (*ev).clone(),
                            pin: pin.clone(),
                            matched_by: "repo+revision",
                        });
                    }
                }
            }
        }

        let pin_sha_set: HashSet<&str> = pin.file_sha256s.iter().map(|s| s.as_str()).collect();
        for sha in &pin.file_sha256s {
            if let Some(cands) = by_first_weight_sha.get(sha) {
                for ev in cands {
                    let Some(w_shas) = weight_shas_by_event.get(&ev.info_hash_hex) else {
                        continue;
                    };
                    if w_shas.is_empty() || !w_shas.iter().all(|s| pin_sha_set.contains(s.as_str()))
                    {
                        continue;
                    }
                    let pk = format!("{}:{}", ev.info_hash_hex, pin.files_cid);
                    if seen_pair.insert(pk) {
                        matches.push(Pin6529Match {
                            event: (*ev).clone(),
                            pin: pin.clone(),
                            matched_by: "sha256",
                        });
                    }
                }
            }
        }
    }

    matches
}

fn run_import_6529(
    input: &ImportInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let relays = if !input.relays.is_empty() {
        input.relays.clone()
    } else {
        env_relays()
    };
    if relays.is_empty() {
        return Err("import 6529: --relays ws://... or NF_RELAYS env is required".into());
    }
    let nsec = input.nsec.clone().or_else(env_nsec);
    if !input.dry_run && nsec.is_none() {
        return Err(
            "import 6529: --nsec nsec1... or NF_NSEC env is required (or pass --dry-run)".into(),
        );
    }

    let pins = fetch_6529_pins(
        input.url.as_deref(),
        input.file.as_deref(),
        input.limit.map(|l| l as usize),
        input.scrape_timeout_ms.unwrap_or(IMPORT_TIMEOUT_MS),
    )?;
    let events = crate::relay::query_model_events(transport, &relays, json!({"limit": 5000}), 25_000)?;
    let matches = match_6529_pins(&events, &pins);

    if input.dry_run {
        let items: Vec<Value> = matches
            .iter()
            .map(|m| {
                json!({
                    "modelId": m.event.model_id,
                    "infoHashV1": m.event.info_hash_hex,
                    "ipfsCid": m.pin.files_cid,
                    "pinName": m.pin.name,
                    "matchedBy": m.matched_by,
                    "alreadyTagged": m.event.ipfs_cids.iter().any(|c| c == &m.pin.files_cid),
                })
            })
            .collect();
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "dryRun": true,
                "source": "6529",
                "pinsScanned": pins.len(),
                "matched": matches.len(),
                "items": items,
            }),
        );
        return Ok(0);
    }

    let secret = decode_secret_key(nsec.as_deref().unwrap())
        .map_err(|e| format!("import 6529: {e}"))?;
    let mut published = 0u64;
    let mut skipped_existing = 0u64;
    let mut errors: Vec<Value> = Vec::new();
    let mut items: Vec<Value> = Vec::new();

    for m in &matches {
        let ev = &m.event;
        let pin = &m.pin;
        if !input.force && ev.ipfs_cids.iter().any(|c| c == &pin.files_cid) {
            skipped_existing += 1;
            items.push(json!({
                "modelId": ev.model_id,
                "infoHashV1": ev.info_hash_hex,
                "ipfsCid": pin.files_cid,
                "status": "skipped-existing",
            }));
            continue;
        }
        let mut ipfs_cids = ev.ipfs_cids.clone();
        if !ipfs_cids.iter().any(|c| c == &pin.files_cid) {
            ipfs_cids.push(pin.files_cid.clone());
        }
        let mut categories = ev.categories.clone();
        if !categories.iter().any(|c| c == "ipfs-6529") {
            categories.push("ipfs-6529".to_string());
        }
        let publish_input = nf_core::nip35::ModelPublishInput {
            title: ev.title.clone(),
            model_id: ev.model_id.clone(),
            info_hash_hex: ev.info_hash_hex.clone(),
            info_hash_v2_hex: ev.info_hash_v2.clone(),
            model_type: Some(ev.model_type),
            revision: ev.revision.clone(),
            upstream: ev.upstream.clone(),
            formats: ev.formats.clone(),
            total_size: Some(ev.total_size),
            trackers: ev.trackers.clone(),
            license: ev.license.clone(),
            architecture: ev.architecture.clone(),
            quantization: ev.quantization.clone(),
            params: ev.params.clone(),
            files: ev
                .files
                .iter()
                .map(|f| nf_core::nip35::ModelFile {
                    name: f.name.clone(),
                    size: f.size,
                    sha256: f.sha256.clone(),
                    pieces_root: f.pieces_root.clone(),
                })
                .collect(),
            web_seeds: ev
                .web_seed_entries
                .iter()
                .filter(|w| !w.flat)
                .map(|w| w.url.clone())
                .collect(),
            flat_web_seeds: ev
                .web_seed_entries
                .iter()
                .filter(|w| w.flat)
                .map(|w| w.url.clone())
                .collect(),
            ipfs_cids,
            categories,
            description: Some(ev.description.clone()),
            seeders: None,
            leechers: None,
            created_at: Some(nf_core::nip35::now_secs().max(ev.event.created_at + 1)),
        };
        match nf_core::nip35::create_model_event(&publish_input, &secret) {
            Ok(updated) => match transport.publish(&relays, 30_000, &updated) {
                Ok(res) if res.accepted => {
                    published += 1;
                    items.push(json!({
                        "modelId": ev.model_id,
                        "infoHashV1": ev.info_hash_hex,
                        "ipfsCid": pin.files_cid,
                        "matchedBy": m.matched_by,
                        "eventId": updated.id,
                        "status": "enriched",
                    }));
                }
                Ok(_) => {
                    items.push(json!({
                        "modelId": ev.model_id,
                        "infoHashV1": ev.info_hash_hex,
                        "ipfsCid": pin.files_cid,
                        "status": "rejected",
                    }));
                }
                Err(e) => {
                    errors.push(json!({"modelId": ev.model_id, "error": e}));
                }
            },
            Err(e) => {
                errors.push(json!({"modelId": ev.model_id, "error": e}));
            }
        }
    }

    write_json_pretty(
        out,
        &json!({
            "ok": errors.is_empty(),
            "source": "6529",
            "pinsScanned": pins.len(),
            "matched": matches.len(),
            "published": published,
            "skippedExisting": skipped_existing,
            "errors": errors,
            "items": items,
        }),
    );
    Ok(if errors.is_empty() { 0 } else { 1 })
}

pub fn run_import(
    input: &ImportInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    if input.source == "6529" {
        return run_import_6529(input, transport, out);
    }
    let limit = input.limit.unwrap_or(if input.source == "openface" { 50 } else { 25 });

    // OpenFace catalog: read from --file (offline). PirateFace: deferred.
    let mut records: Vec<ImportedRecord> = Vec::new();
    if input.source == "openface" {
        if let Some(file) = &input.file {
            records = fetch_openface_records(file);
        }
        // URL catalog fetch is not available in this offline build.
    }

    // filter by explicit repos
    if !input.repos.is_empty() {
        records.retain(|r| input.repos.iter().any(|repo| repo == &r.input.model_id));
    }
    // filter by type
    if let Some(t) = &input.model_type {
        let want = if t == "dataset" {
            nf_core::nip35::ModelType::Dataset
        } else {
            nf_core::nip35::ModelType::Model
        };
        records.retain(|r| r.input.model_type == Some(want));
    }
    // filter by min seeders
    if let Some(min) = input.min_seeders {
        records.retain(|r| (r.upstream_seeders.unwrap_or(0) as u64) >= min);
    }
    // sort by upstream seeders desc
    records.sort_by(|a, b| {
        (b.upstream_seeders.unwrap_or(-1)).cmp(&a.upstream_seeders.unwrap_or(-1))
    });
    let matched = records.len();
    let selected: Vec<ImportedRecord> = records.into_iter().take(limit as usize).collect();

    if input.dry_run {
        let items: Vec<Value> = selected
            .iter()
            .map(|r| {
                json!({
                    "modelId": r.input.model_id,
                    "type": r.input.model_type.map(|t| t.as_str()).unwrap_or("model"),
                    "infoHashV1": r.input.info_hash_hex,
                    "infoHashV2": r.input.info_hash_v2_hex,
                    "totalSize": r.input.total_size.unwrap_or(0),
                    "formats": r.input.formats.clone(),
                    "trackers": r.input.trackers.len(),
                    "webSeeds": r.input.web_seeds.len(),
                    "flatWebSeeds": r.input.flat_web_seeds.len(),
                    "upstreamSeeders": r.upstream_seeders,
                })
            })
            .collect();
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "dryRun": true,
                "source": input.source,
                "matched": matched,
                "selected": selected.len(),
                "items": items,
            }),
        );
        return Ok(0);
    }

    // Real run: require nsec + relays (import.ts:607-613)
    let nsec = input.nsec.clone().or_else(env_nsec);
    let nsec = match nsec {
        Some(n) => n,
        None => {
            return Err(
                "import: --nsec nsec1... or OW_NSEC env is required (or pass --dry-run)".into(),
            )
        }
    };
    let relays = if !input.relays.is_empty() {
        input.relays.clone()
    } else {
        env_relays()
    };
    if relays.is_empty() {
        return Err(
            "import: --relays ws://... or OW_RELAYS env is required (or pass --dry-run)".into(),
        );
    }
    let secret = decode_secret_key(&nsec).map_err(|e| format!("import: {e}"))?;

    // Deduplicate against infohashes already stored on the relay
    let mut existing_hashes: Vec<String> = Vec::new();
    if !input.force {
        let events = crate::relay::query_model_events(transport, &relays, json!({}), 30_000)
            .unwrap_or_default();
        for parsed in events {
            existing_hashes.push(parsed.info_hash_hex.to_lowercase());
        }
    }

    let mut published = 0u64;
    let mut skipped_existing = 0u64;
    let mut errors: Vec<Value> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    // (item index, record) pairs for successfully published models — import.ts:705
    let mut published_records: Vec<(usize, ImportedRecord)> = Vec::new();

    for rec in &selected {
        let hash = rec.input.info_hash_hex.to_lowercase();
        if !input.force && existing_hashes.contains(&hash) {
            skipped_existing += 1;
            items.push(json!({
                "modelId": rec.input.model_id,
                "type": rec.input.model_type.map(|t| t.as_str()).unwrap_or("model"),
                "infoHashV1": hash,
                "status": "skipped-existing",
            }));
            continue;
        }
        let mut publish_input = rec.input.clone();
        if input.with_health && rec.upstream_seeders.is_some() {
            publish_input.seeders = rec.upstream_seeders;
            publish_input.leechers = Some(rec.upstream_leechers.unwrap_or(0));
        }
        match nf_core::nip35::create_model_event(&publish_input, &secret) {
            Ok(event) => {
                match transport.publish(&relays, 30_000, &event) {
                    Ok(res) if res.accepted => {
                        published += 1;
                        existing_hashes.push(hash.clone());
                        published_records.push((items.len(), rec.clone()));
                        items.push(json!({
                            "modelId": rec.input.model_id,
                            "type": publish_input.model_type.map(|t| t.as_str()).unwrap_or("model"),
                            "infoHashV1": hash,
                            "eventId": event.id,
                            "status": "published",
                        }));
                    }
                    Ok(_) => {
                        items.push(json!({
                            "modelId": rec.input.model_id,
                            "type": publish_input.model_type.map(|t| t.as_str()).unwrap_or("model"),
                            "infoHashV1": hash,
                            "status": "rejected",
                        }));
                    }
                    Err(e) => {
                        errors.push(json!({"modelId": rec.input.model_id, "error": e}));
                    }
                }
            }
            Err(e) => {
                errors.push(json!({"modelId": rec.input.model_id, "error": e}));
            }
        }
    }

    // import.ts:705-737 — --scrape: publish kind-2005 swarm-health events for the
    // just-published records. Tracker scraping is deferred in this offline build,
    // so the swarm counts fall back to the catalog health values (best-effort:
    // errors are swallowed like the reference's try/catch).
    let mut scraped_published = 0u64;
    if input.scrape && !published_records.is_empty() {
        for (idx, rec) in &published_records {
            let seeders = rec.upstream_seeders.unwrap_or(0);
            let health_input = nf_core::health::SwarmHealthInput {
                info_hash_hex: rec.input.info_hash_hex.clone(),
                info_hash_v2_hex: rec.input.info_hash_v2_hex.clone(),
                model_id: Some(rec.input.model_id.clone()),
                seeders,
                leechers: rec.upstream_leechers.unwrap_or(0),
                completed: 0,
                trackers: rec.input.trackers.clone(),
                created_at: None,
                content: None,
            };
            let hev =
                match nf_core::health::create_swarm_health_event(&health_input, &secret) {
                    Ok(e) => e,
                    Err(_) => continue,
                };
            if let Ok(res) = transport.publish(&relays, 30_000, &hev) {
                if res.accepted {
                    scraped_published += 1;
                    if let Some(obj) = items.get_mut(*idx).and_then(|v| v.as_object_mut()) {
                        obj.insert("scrapedSeeders".into(), json!(seeders));
                    }
                }
            }
        }
    }

    write_json_pretty(
        out,
        &json!({
            "ok": errors.is_empty(),
            "source": input.source,
            "matched": selected.len(),
            "selected": selected.len(),
            "published": published,
            "skippedExisting": skipped_existing,
            "scrapedPublished": scraped_published,
            "errors": errors,
            "items": items,
        }),
    );
    Ok(if errors.is_empty() { 0 } else { 1 })
}