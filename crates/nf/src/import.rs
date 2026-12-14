//! `nf import` — parity of apps/cli/src/import.ts (dry-run + real-run JSON).
//! The openface catalog is read from a local `--file` JSONL fixture (offline);
//! the real run publishes via the injected transport. PirateFace catalog
//! fetching is deferred (no public network in this build).

use std::io::Write;

use serde_json::{json, Value};

use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::relay::RelayTransport;
use crate::util::{env_nsec, env_relays, write_json_pretty};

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

pub fn run_import(
    input: &ImportInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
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