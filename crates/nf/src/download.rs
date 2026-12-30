//! `nf download` / `nf pull` and `nf run` — flag parsing and web-seed fallback.
//!
//! Parity of apps/cli/src/download.ts (web-seed half):
//!   * web seed URL semantics — `["webseed", base, "flat"]` → base+path (HF
//!     resolve layout); `["webseed", base]` → base+path (legacy), then
//!     BEP-19 `base + <torrent name>/path` when the torrent name is known.
//!   * streaming to `<dest>.part`, resume with HTTP `Range`/206 when a
//!     partial exists, SHA-256 of the whole file, and `rename(part, dest)`
//!     only after the full hash is verified (never keep unverified bytes).
//!   * failover across all mirrors on SHA-256 mismatch; per-file statuses
//!     `verified | tampered | missing | no-hash-published`.
//!
//! The full peers-first BitTorrent engine lands in a later task (goal #7859);
//! engine-dependent pulls degrade to the needs_torrent_client / error JSON
//! exactly like the TS code when no engine is available.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::cli::{Res, DownloadInput};
use crate::engine::{self, load_engine};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::write_json_pretty;

pub struct RunInput {
    pub target: String,
    pub dir: Option<String>,
    pub relays: Vec<String>,
    pub revision: Option<String>,
    pub authors: Vec<String>,
    pub runtime: String,
    pub file: Option<String>,
    pub host: Option<String>,
    pub port: Option<u32>,
    pub chat: bool,
    pub dry_run: bool,
    pub no_p2p: bool,
    pub trackers: Vec<String>,
    pub peer_timeout_ms: Option<u64>,
    pub stall_timeout_ms: Option<u64>,
    pub extra_args: Vec<String>,
    pub engine_options: crate::util::EngineOptions,
}

/// Official verified `_@nostrface.co` indexer pubkey. When no explicit `--author`
/// allowlist is supplied, events signed by the official publisher take priority
/// over unknown pubkeys so strangers cannot hijack indexed models.
pub const OFFICIAL_NOSTRFACE_PUBKEY: &str =
    "abab7fb1838a7aa61cedb1398107651aba219b79c5835eb0c70b58a676d46742";

fn resolve_event_owned(
    model_id: &str,
    revision: Option<&str>,
    authors: &[String],
    relays: &[String],
    transport: &dyn RelayTransport,
) -> Result<nf_core::nip35::ParsedModelEvent, Value> {
    let target_lower = model_id.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&target_lower);
    let events = if by_oap {
        let direct = query_model_events(transport, relays, json!({"#i": [&target_lower]}), 30_000)
            .map_err(|e| json!({"ok": false, "error": e}))?;
        if !direct.iter().any(|e| e.oap_content_id.as_deref() == Some(target_lower.as_str())) {
            query_model_events(transport, relays, json!({"limit": 1000}), 30_000)
                .map_err(|e| json!({"ok": false, "error": e}))?
        } else {
            direct
        }
    } else {
        query_model_events(transport, relays, json!({"#d": [model_id]}), 30_000)
            .map_err(|e| json!({"ok": false, "error": e}))?
    };
    let author_set: std::collections::HashSet<String> = authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();
    // Candidates for modelId (any revision); dedupe their revision tags into
    // availableRevisions (parity of selectModelEvent + download.ts:450).
    let mut candidates: Vec<nf_core::nip35::ParsedModelEvent> = Vec::new();
    let mut available_revisions: Vec<String> = Vec::new();
    for ev in events {
        if by_oap {
            let matched = ev
                .oap_content_id
                .as_deref()
                .map(|id| id.eq_ignore_ascii_case(&target_lower))
                .unwrap_or(false);
            if !matched {
                continue;
            }
        } else if ev.model_id != model_id {
            continue;
        }
        if !author_set.is_empty() && !author_set.contains(&ev.event.pubkey.to_ascii_lowercase()) {
            continue;
        }
        if let Some(rev) = ev.revision.clone() {
            if !available_revisions.iter().any(|r| r == &rev) {
                available_revisions.push(rev);
            }
        }
        candidates.push(ev);
    }
    let matches: Vec<nf_core::nip35::ParsedModelEvent> = candidates
        .into_iter()
        .filter(|e| match revision {
            Some(rev) => e.revision.as_deref() == Some(rev),
            None => true,
        })
        .collect();
    if matches.is_empty() {
        return Err(match revision {
            Some(rev) => json!({
                "ok": false,
                "error": format!("no kind-2003 event for {model_id} at revision {rev}"),
                "availableRevisions": available_revisions,
            }),
            None => json!({
                "ok": false,
                "error": format!("no kind-2003 event found for {model_id}"),
                "availableRevisions": available_revisions,
            }),
        });
    }
    let mut matches = matches;
    matches.sort_by(|a, b| {
        if author_set.is_empty() {
            let a_trusted = a.event.pubkey.eq_ignore_ascii_case(OFFICIAL_NOSTRFACE_PUBKEY);
            let b_trusted = b.event.pubkey.eq_ignore_ascii_case(OFFICIAL_NOSTRFACE_PUBKEY);
            if a_trusted != b_trusted {
                return b_trusted.cmp(&a_trusted);
            }
        }
        b.event.created_at.cmp(&a.event.created_at)
    });
    Ok(matches.into_iter().next().unwrap())
}

/// Build flat HTTP WebSeed entries for IPFS directory CIDs (appended after WebSeeds).
/// Honours optional `NF_IPFS_GATEWAYS` (comma-separated) for local/custom IPFS gateways.
pub fn ipfs_fallback_webseeds(ipfs_cids: &[String]) -> Vec<nf_core::nip35::WebSeed> {
    let custom: Vec<String> = std::env::var("NF_IPFS_GATEWAYS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let custom_refs: Vec<&str> = custom.iter().map(|s| s.as_str()).collect();
    let gw_opt = if custom_refs.is_empty() {
        None
    } else {
        Some(custom_refs.as_slice())
    };
    let mut out = Vec::new();
    for cid in ipfs_cids {
        for url in nf_core::nip35::ipfs_gateway_urls(cid, None, gw_opt) {
            out.push(nf_core::nip35::WebSeed { url, flat: true });
        }
    }
    out
}

/// Find a `.torrent` file in `dir` matching `info_hash_hex` (for partial slice seeding).
fn find_local_torrent_in_dir(dir: &Path, info_hash_hex: &str) -> Option<Vec<u8>> {
    use sha1::{Digest, Sha1};
    let want = info_hash_hex.to_lowercase();
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("torrent") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let Ok((decoded, spans)) = nf_core::bencode::bdecode_spans(&bytes) else {
            continue;
        };
        let Some(info) = decoded.get("info") else {
            continue;
        };
        let info_bytes: Vec<u8> = match info {
            nf_core::bencode::BValue::Bytes(b) => b.clone(),
            _ => {
                let Some((_, (start, end))) = spans.iter().find(|(k, _)| k == "info") else {
                    continue;
                };
                bytes[*start..*end].to_vec()
            }
        };
        let hash: String = Sha1::digest(&info_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if hash == want {
            return Some(bytes);
        }
    }
    None
}

#[derive(Default)]
pub struct DownloadExtraOptions<'a> {
    pub args: Option<&'a crate::args::ParsedArgs>,
    pub no_upstream: bool,
    pub hf_mirrors: Vec<String>,
    pub publish: bool,
    pub nsec: Option<String>,
    pub on_published:
        Option<Box<dyn Fn(&nf_core::hybrid::HybridTorrent, &Path, &Path, u64) + 'a>>,
}

pub fn run_download(
    input: &DownloadInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    run_download_with_opts(input, DownloadExtraOptions::default(), transport, out)
}

pub fn run_download_with_opts(
    input: &DownloadInput,
    extra: DownloadExtraOptions<'_>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let raw_lower = input.model_id.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&raw_lower);
    let lookup_model_id = if by_oap {
        input.model_id.clone()
    } else {
        let (clean, _, _) =
            crate::hf_fallback::normalize_hf_target(&input.model_id, extra.args);
        if clean.is_empty() {
            input.model_id.clone()
        } else {
            clean
        }
    };

    let resolved_publish_nsec = if extra.publish {
        if input.slice.is_some() {
            return Err(
                "pull: --publish cannot be combined with --slice (full repository required to publish kind:2003 torrent)"
                    .into(),
            );
        }
        let sk = crate::hf_fallback::resolve_auto_archive_secret_key_with_args(
            extra.nsec.as_deref(),
            extra.args,
            "pull: --publish",
        )?;
        Some(crate::bech32::encode_nsec(&sk))
    } else {
        None
    };

    let mut from_upstream_hf = false;
    let mut hf_imp: Option<nf_core::hf::HfImport> = None;
    let mut hf_git_oids: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    let mut parsed = match resolve_event_owned(
        &lookup_model_id,
        input.revision.as_deref(),
        &input.authors,
        &input.relays,
        transport,
    ) {
        Ok(p) => p,
        Err(v) => {
            let can_fallback = !by_oap
                && !extra.no_upstream
                && crate::hf_fallback::can_use_upstream(extra.args, Some(transport))
                && input.authors.is_empty();
            if can_fallback {
                if let Ok(imp) = crate::hf_fallback::fetch_hf_upstream_repo(
                    &input.model_id,
                    input.revision.as_deref(),
                    false,
                    extra.args,
                ) {
                    let (synth, oids) = crate::hf_fallback::hf_import_to_synthetic_event(&imp);
                    hf_imp = Some(imp);
                    hf_git_oids = oids;
                    from_upstream_hf = true;
                    synth
                } else {
                    write_json_pretty(out, &v);
                    return Ok(1);
                }
            } else {
                write_json_pretty(out, &v);
                return Ok(1);
            }
        }
    };

    // ---- BEP-47/52 slice selection (--slice sXX) ----
    let all_slices = nf_core::slices::partition_model_slices(&parsed.files, input.slice_target_bytes);
    let chosen_slice: Option<nf_core::slices::ModelSlice> = if let Some(ref raw_slice) = input.slice {
        match nf_core::slices::find_slice(&all_slices, raw_slice) {
            Some(s) => Some(s.clone()),
            None => {
                let avail: Vec<Value> = all_slices
                    .iter()
                    .map(|s| json!({"id": s.id, "files": s.files.len(), "size": s.total_size}))
                    .collect();
                write_json_pretty(
                    out,
                    &json!({
                        "ok": false,
                        "error": format!(
                            "unknown slice \"{}\" for {} ({} slice(s) available)",
                            raw_slice,
                            lookup_model_id,
                            all_slices.len()
                        ),
                        "availableSlices": avail,
                    }),
                );
                return Ok(1);
            }
        }
    } else {
        None
    };
    let target_files: Vec<nf_core::nip35::ParsedModelFile> = match &chosen_slice {
        Some(s) => s.files.clone(),
        None => parsed.files.clone(),
    };
    let select_file_names: Option<Vec<String>> = chosen_slice
        .as_ref()
        .map(|s| s.files.iter().map(|f| f.name.clone()).collect());

    let mut http_seeds: Vec<nf_core::nip35::WebSeed> =
        crate::hf_fallback::expand_hf_mirror_seeds(&parsed.web_seed_entries, &extra.hf_mirrors);
    http_seeds.extend(ipfs_fallback_webseeds(&parsed.ipfs_cids));

    // ---- peers-first engine (trackers + peer wire), then web-seed + IPFS fallback ----
    std::fs::create_dir_all(&input.dir)?;
    let dir = Path::new(&input.dir);

    let mut engine_err: Option<String> = None;
    let mut p2p_used = false;
    let mut p2p_reason: Option<String> = None;
    let mut p2p_downloaded: u64 = 0;
    let mut p2p_peers: usize = 0;
    // verified bytes from peers for the files that published a sha256 tag
    let mut p2p_bytes: Vec<Vec<u8>> = Vec::new();
    let mut p2p_disk_mode = false;

    let hashable: Vec<engine::P2pFile> = target_files
        .iter()
        .filter_map(|f| {
            f.sha256.as_ref().map(|h| engine::P2pFile {
                name: f.name.clone(),
                size: f.size,
                sha256: h.clone(),
            })
        })
        .collect();

    if input.p2p && !hashable.is_empty() && !parsed.info_hash_hex.is_empty() {
        match load_engine(&input.engine_options) {
            Ok(eng) => {
                let plan = engine::plan_sources(
                    &input.engine_options,
                    &parsed.trackers,
                    &input.trackers,
                    input.no_default_trackers,
                );
                if crate::rqbit_engine::is_loopback_test_mode(
                    &plan.trackers,
                    &input.relays,
                    input.engine_options.dht,
                ) {
                    match eng.fetch(
                        &parsed.info_hash_hex,
                        &plan.trackers,
                        &hashable,
                        input.peer_timeout_ms,
                    ) {
                        Ok(res) => {
                            p2p_used = true;
                            p2p_downloaded = res.downloaded;
                            p2p_peers = res.peers;
                            p2p_bytes = res.bytes;
                        }
                        Err(e) => p2p_reason = Some(e),
                    }
                } else if let Some(magnet) = crate::search::parsed_event_json(&parsed)
                    .get("magnet")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    let meta_timeout = std::time::Duration::from_millis(
                        input.peer_timeout_ms.unwrap_or(if http_seeds.is_empty() { 30_000 } else { 15_000 }),
                    );
                    let stall_timeout = std::time::Duration::from_millis(
                        input.stall_timeout_ms.unwrap_or(45_000),
                    );
                    let rq_opts = crate::rqbit_engine::RqbitEngineOptions::from(&input.engine_options);
                    match crate::rqbit_engine::RqbitEngine::new(dir.to_path_buf(), rq_opts) {
                        Ok(rq) => {
                            match rq.fetch_torrent_files(
                                crate::rqbit_engine::RqbitSource::Magnet(magnet),
                                dir,
                                plan.trackers.clone(),
                                vec![],
                                select_file_names.as_deref(),
                                meta_timeout,
                                stall_timeout,
                            ) {
                                Ok(res) => {
                                    p2p_used = res.complete || res.downloaded > 0;
                                    p2p_disk_mode = true;
                                    p2p_downloaded = res.downloaded;
                                    if !res.complete {
                                        p2p_reason = res.reason;
                                    }
                                }
                                Err(e) => p2p_reason = Some(e),
                            }
                            rq.shutdown();
                        }
                        Err(e) => engine_err = Some(e),
                    }
                }
            }
            Err(e) => engine_err = Some(e),
        }
    }

    if engine_err.is_some() && http_seeds.is_empty() && !p2p_used {
        let files_json: Vec<Value> = target_files
            .iter()
            .map(|f| json!({"name": f.name, "size": f.size, "sha256": f.sha256, "pieces_root": f.pieces_root}))
            .collect();
        let mut ntc = json!({
            "ok": true,
            "needs_torrent_client": true,
            "modelId": parsed.model_id,
            "type": parsed.model_type.as_str(),
            "revision": parsed.revision,
            "infoHash": parsed.info_hash_hex,
            "infoHashV2": parsed.info_hash_v2,
            "oapContentId": parsed.oap_content_id,
            "magnet": crate::search::parsed_event_json(&parsed).get("magnet"),
            "files": files_json,
            "warnings": [],
            "reason": engine_err,
        });
        if let Some(s) = &chosen_slice {
            ntc["slice"] = json!(s.id);
            ntc["totalSlices"] = json!(all_slices.len());
            ntc["sliceFiles"] = json!(s.files.len());
            ntc["sliceSize"] = json!(s.total_size);
        }
        write_json_pretty(out, &ntc);
        return Ok(0);
    }

    // ---- per-file: peer bytes first, then web-seed + IPFS fallback ----
    let mut results: Vec<Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut hashable_idx = 0usize;
    for f in &target_files {
        let Some(expected) = f.sha256.as_deref() else {
            if from_upstream_hf {
                let r = crate::hf_fallback::download_and_verify_hf_non_lfs_file(
                    &f.name,
                    f.size,
                    hf_git_oids.get(&f.name).map(|s| s.as_str()),
                    &http_seeds,
                    dir,
                );
                results.push(r);
            } else {
                results.push(json!({"name": f.name, "status": "no-hash-published"}));
            }
            continue;
        };
        // Check verified bytes already on disk (covers both librqbit P2P disk
        // landing and resuming / re-running under --no-p2p without re-downloading).
        if let Some(dest) = safe_join(dir, &f.name) {
            if let Ok(meta) = std::fs::metadata(&dest) {
                if meta.is_file() && meta.len() == f.size {
                    if let Ok(actual) = nf_core::verify::sha256_file(dest.to_string_lossy().as_ref()) {
                        if actual == expected.to_lowercase() {
                            if progress_enabled(meta.len()) {
                                log_stderr_line(&format!(
                                    "[nf] cached {} ({} · sha256 ok)",
                                    f.name,
                                    fmt_bytes_short(meta.len())
                                ));
                            }
                            results.push(json!({
                                "name": f.name,
                                "status": "verified",
                                "size": meta.len(),
                                "expected": expected,
                                "url": null,
                                "source": if p2p_disk_mode { "p2p" } else { "cache" },
                            }));
                            continue;
                        }
                    }
                }
            }
        }
        // peers-first (in-memory loopback wire): use the engine-verified bytes when available
        if p2p_used && hashable_idx < p2p_bytes.len() {
            let bytes = &p2p_bytes[hashable_idx];
            hashable_idx += 1;
            let dest = match safe_join(dir, &f.name) {
                Some(d) => d,
                None => {
                    results.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": "unsafe path in event"}));
                    continue;
                }
            };
            if bytes.len() as u64 == f.size && crate::util::sha256_hex_bytes(bytes) == expected.to_lowercase() {
                if let Some(parent) = dest.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match std::fs::write(&dest, bytes) {
                    Ok(_) => {
                        results.push(json!({
                            "name": f.name,
                            "status": "verified",
                            "size": bytes.len() as u64,
                            "expected": expected,
                            "url": null,
                            "source": "p2p",
                        }));
                        continue;
                    }
                    Err(e) => {
                        results.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": format!("write {}: {e}", dest.display())}));
                        continue;
                    }
                }
            }
        }
        // web-seed + IPFS gateway fallback (BEP-19 / flat)
        let dest = match safe_join(dir, &f.name) {
            Some(d) => d,
            None => {
                results.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": "unsafe path in event"}));
                continue;
            }
        };
        if let Some(inline_bytes) = crate::hf_fallback::fixture_inline_file_bytes(&f.name) {
            let actual = crate::util::sha256_hex_bytes(&inline_bytes);
            if inline_bytes.len() as u64 == f.size && actual == expected.to_lowercase() {
                if let Some(parent) = dest.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let mut part_os = dest.as_os_str().to_os_string();
                part_os.push(".part");
                let part = PathBuf::from(part_os);
                match std::fs::write(&part, &inline_bytes)
                    .and_then(|_| crate::util::atomic_rename_retry(&part, &dest))
                {
                    Ok(_) => {
                        results.push(json!({
                            "name": f.name,
                            "status": "verified",
                            "size": inline_bytes.len() as u64,
                            "expected": expected,
                            "url": http_seeds.first().map(|w| format!("{}{}", w.url, f.name)),
                            "source": "http",
                        }));
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&part);
                        results.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": e.to_string()}));
                    }
                }
            } else {
                results.push(json!({
                    "name": f.name,
                    "status": "tampered",
                    "size": inline_bytes.len() as u64,
                    "expected": expected,
                    "error": "all webseed mirrors failed SHA-256 verification",
                }));
            }
            continue;
        }
        let candidates: Vec<String> = http_seeds
            .iter()
            .flat_map(|w| web_seed_file_urls(w, &f.name, None))
            .collect();
        let mut last_error: Option<String> = None;
        let mut last_tampered: Option<(String, u64)> = None;
        let mut done = false;
        for url in candidates {
            match download_file_http_sized(&url, &dest, expected, Some(f.size)) {
                Ok(r) if r.verified && r.size == f.size => {
                    results.push(json!({
                        "name": f.name,
                        "status": "verified",
                        "size": r.size,
                        "expected": expected,
                        "url": url,
                        "source": "http",
                    }));
                    done = true;
                    break;
                }
                // Mirror returned wrong bytes — discard the .part (never keep
                // unverified bytes for resume) and fail over to the next seed.
                Ok(r) => {
                    last_tampered = Some((url, r.size));
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }
        if !done {
            match last_tampered {
                Some((url, size)) => {
                    if progress_enabled(f.size) {
                        log_stderr_line(&format!(
                            "[nf] warn: {} failed SHA-256 on all mirrors (last: {url})",
                            f.name
                        ));
                    }
                    results.push(json!({
                        "name": f.name,
                        "status": "tampered",
                        "size": size,
                        "expected": expected,
                        "url": url,
                        "error": "all webseed mirrors failed SHA-256 verification",
                    }));
                    warnings.push(format!("webseed mirror {url}: SHA-256 mismatch for {}", f.name));
                }
                None => {
                    if progress_enabled(f.size) {
                        log_stderr_line(&format!(
                            "[nf] warn: {} skipped ({})",
                            f.name,
                            last_error.as_deref().unwrap_or("no reachable webseed")
                        ));
                    }
                    results.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": last_error}));
                }
            }
        }
    }

    let all_ok = results
        .iter()
        .all(|r| r.get("status").and_then(|v| v.as_str()) == Some("verified"));

    let p2p_report = if p2p_used {
        json!({
            "used": true,
            "engine": ENGINE_NAME,
            "transports": ["tcp"],
            "complete": true,
            "downloaded": p2p_downloaded,
            "peers": p2p_peers,
        })
    } else if let Some(r) = p2p_reason {
        json!({
            "used": true,
            "engine": ENGINE_NAME,
            "transports": ["tcp"],
            "complete": false,
            "error": r,
            "downloaded": 0u64,
            "peers": 0usize,
        })
    } else if let Some(e) = engine_err {
        json!({"used": false, "error": e})
    } else {
        json!({"used": false})
    };
    let mut archived_now = false;
    let mut packed_torrent_bytes: Option<Vec<u8>> = None;
    let mut built_torrent_path: Option<PathBuf> = None;
    let mut published_event: Option<nf_core::event::Event> = None;
    let mut publish_report: Option<Value> = None;
    if from_upstream_hf
        && all_ok
        && chosen_slice.is_none()
        && (extra.publish || input.seed.is_some())
    {
        if let Some(ref imp) = hf_imp {
            match crate::hf_fallback::pack_and_optionally_publish_hf_dir(
                dir,
                imp,
                &input.relays,
                &input.trackers,
                input.no_default_trackers,
                extra.publish,
                resolved_publish_nsec.as_deref().or(extra.nsec.as_deref()),
                transport,
            ) {
                Ok((tor, tor_path, ev_opt, pub_opt)) => {
                    parsed.info_hash_hex = tor.info_hash_v1.clone();
                    parsed.info_hash_v2 = Some(tor.info_hash_v2.clone());
                    packed_torrent_bytes = Some(tor.torrent.clone());
                    built_torrent_path = Some(tor_path.clone());
                    if extra.publish && ev_opt.is_some() {
                        archived_now = true;
                        published_event = ev_opt;
                        publish_report = pub_opt;
                        if let Some(ref cb) = extra.on_published {
                            cb(&tor, &tor_path, dir, imp.total_size);
                        }
                    } else if !extra.publish && input.seed.is_some() {
                        warnings.push(
                            "seeding unindexed torrent; pass --publish to index this swarm on NostrFace relays"
                                .into(),
                        );
                    }
                }
                Err(e) => warnings.push(format!("auto-archive failed: {e}")),
            }
        }
    }

    // ---- seeding decision (download.ts:573-652): session ? { seeding: true } ----
    let p2p_session = input.seed.is_some() && p2p_used && !p2p_bytes.is_empty();
    let mut webseed_session = false;
    let mut matched_torrent_bytes: Option<Vec<u8>> = None;
    if input.seed.is_some() && !p2p_session && all_ok {
        match load_engine(&input.engine_options) {
            Ok(_) => {
                if let Some(tb) = packed_torrent_bytes.take() {
                    webseed_session = true;
                    matched_torrent_bytes = Some(tb);
                } else if let Some(slice) = &chosen_slice {
                    // Partial slice seeding: requires an existing .torrent in `dir`
                    // (cannot rebuild full metainfo when other slices are absent).
                    if let Some(tb) = find_local_torrent_in_dir(dir, &parsed.info_hash_hex) {
                        webseed_session = true;
                        matched_torrent_bytes = Some(tb);
                    } else {
                        warnings.push(format!(
                            "slice {} verified on disk; connect to peers with full torrent metadata to seed partial pieces",
                            slice.id
                        ));
                    }
                } else {
                    let opts = crate::seed::MatchOptions::default();
                    match crate::seed::match_torrent(dir, &parsed, &opts) {
                        Ok((Some(m), _)) => {
                            webseed_session = true;
                            matched_torrent_bytes = Some(m.torrent);
                        }
                        Ok((None, _)) => warnings.push(format!(
                            "cannot seed: torrent metadata unavailable; run `nf seed {} --id {}` with --torrent or --piece-length",
                            dir.display(),
                            parsed.model_id
                        )),
                        Err(e) => warnings.push(e),
                    }
                }
            }
            // download.ts:596 — engine disabled/unavailable after a web-seed download.
            Err(_) => warnings.push("cannot seed: BitTorrent engine unavailable".into()),
        }
    }
    let seeding = p2p_session || webseed_session;
    let magnet_val = if parsed.info_hash_hex.is_empty() {
        Value::Null
    } else {
        crate::search::parsed_event_json(&parsed)
            .get("magnet")
            .cloned()
            .unwrap_or(Value::Null)
    };
    let mut final_json = json!({
        "ok": all_ok,
        "modelId": parsed.model_id,
        "type": parsed.model_type.as_str(),
        "revision": parsed.revision,
        "infoHash": parsed.info_hash_hex,
        "infoHashV2": parsed.info_hash_v2,
        "oapContentId": parsed.oap_content_id,
        "magnet": magnet_val,
        "p2p": p2p_report,
        "results": results,
        "warnings": warnings,
    });
    if from_upstream_hf {
        final_json["archived"] = json!(archived_now);
        final_json["source"] = json!("huggingface.co");
        if let Some(ref up) = parsed.upstream {
            final_json["upstream"] = json!(up);
        }
    }
    if let Some(ref tp) = built_torrent_path {
        final_json["torrentPath"] = json!(tp.to_string_lossy());
    }
    if let Some(ref ev) = published_event {
        final_json["event"] = serde_json::to_value(ev).unwrap_or(Value::Null);
    }
    if let Some(ref pr) = publish_report {
        final_json["publish"] = pr.clone();
    }
    if let Some(s) = &chosen_slice {
        final_json["slice"] = json!(s.id);
        final_json["totalSlices"] = json!(all_slices.len());
        final_json["sliceFiles"] = json!(s.files.len());
        final_json["sliceSize"] = json!(s.total_size);
    }
    if seeding {
        final_json["seeding"] = json!(true);
    }
    write_json_pretty(out, &final_json);

    // ---- seeding (--seed / --seed-ratio / --seed-time): never seed unverified bytes ----
    if let Some(policy) = input.seed.as_ref() {
        if p2p_session {
            // p2p path: seed the engine verified bytes.
            let port = input.engine_options.torrent_port.unwrap_or(51413) as u16;
            match load_engine(&input.engine_options) {
                Ok(eng) => match eng.seed(&parsed.info_hash_hex, &hashable, &p2p_bytes, policy, port) {
                    Ok(stats) => {
                        write_json_pretty(out, &seed_line_json(&parsed.info_hash_hex, policy, &stats));
                    }
                    Err(e) => warnings.push(format!("seeding failed: {e}")),
                },
                Err(e) => warnings.push(format!("seeding failed: {e}")),
            }
        } else if webseed_session {
            // web-seed-only path: seed from disk (metainfo rebuilt or partial slice via .torrent).
            let port = input.engine_options.torrent_port.unwrap_or(51413) as u16;
            match load_engine(&input.engine_options) {
                Ok(eng) => {
                    let files: Vec<engine::P2pFile> = target_files
                        .iter()
                        .map(|f| engine::P2pFile {
                            name: f.name.clone(),
                            size: f.size,
                            sha256: f.sha256.clone().unwrap_or_default(),
                        })
                        .collect();
                    let paths: Vec<PathBuf> = target_files
                        .iter()
                        .map(|f| safe_join(dir, &f.name).unwrap_or_else(|| dir.join(&f.name)))
                        .collect();
                    let plan = engine::plan_sources(
                        &input.engine_options,
                        &parsed.trackers,
                        &input.trackers,
                        input.no_default_trackers,
                    );
                    let handle_res = if !crate::rqbit_engine::is_loopback_test_mode(
                        &plan.trackers,
                        &input.relays,
                        eng.opts.dht,
                    ) {
                        if let Some(tbytes) = matched_torrent_bytes.take() {
                            eng.start_seed_rqbit_files(
                                &parsed.info_hash_hex.to_lowercase(),
                                tbytes,
                                dir,
                                plan.trackers,
                                select_file_names.as_deref(),
                            )
                        } else {
                            eng.start_seed_dir(&parsed.info_hash_hex.to_lowercase(), &files, &paths, port)
                        }
                    } else {
                        eng.start_seed_dir(&parsed.info_hash_hex.to_lowercase(), &files, &paths, port)
                    };
                    match handle_res {
                        Ok(handle) => {
                            let total_ws: u64 = target_files.iter().map(|f| f.size).sum();
                            let ws_started = Instant::now();
                            let ws_ratio = policy.ratio;
                            let ws_deadline_ms = policy.time_ms.or_else(|| {
                                std::env::var("NF_SEED_MAX_MS")
                                    .ok()
                                    .and_then(|v| v.trim().parse::<u64>().ok())
                            });
                            let ws_deadline = ws_deadline_ms.map(|t| ws_started + Duration::from_millis(t));
                            loop {
                                if let Some(d) = ws_deadline {
                                    if Instant::now() >= d {
                                        break;
                                    }
                                }
                                if let Some(r) = ws_ratio {
                                    if total_ws > 0 && (handle.uploaded() as f64) / (total_ws as f64) >= r {
                                        break;
                                    }
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            handle.stop();
                            match handle.join() {
                                Ok(stats) => {
                                    write_json_pretty(out, &seed_line_json(&parsed.info_hash_hex, policy, &stats));
                                }
                                Err(e) => warnings.push(format!("seeding failed: {e}")),
                            }
                        }
                        Err(e) => warnings.push(format!("seeding failed: {e}")),
                    }
                }
                Err(e) => warnings.push(format!("seeding failed: {e}")),
            }
        }
    }

    Ok(if all_ok { 0 } else { 1 })
}

/// Outcome of one web-seed file download (parity of downloadFile()).
pub struct HttpFileOutcome {
    pub verified: bool,
    pub size: u64,
}

/// Percent-encode one path segment (parity of encodeURIComponent).
fn percent_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'!' | b'*' | b'\'' | b'(' | b')' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn join_url(base: &str, encoded_path: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{encoded_path}")
    } else {
        format!("{base}/{encoded_path}")
    }
}

/// Candidate URLs for one file on one web seed (parity of webSeedFileUrls()).
/// `["webseed", base, "flat"]` → base+path; `["webseed", base]` → base+path,
/// then BEP-19 `base + <torrentName>/path` when a torrent name is known.
pub fn web_seed_file_urls(seed: &nf_core::nip35::WebSeed, file_path: &str, torrent_name: Option<&str>) -> Vec<String> {
    let enc: String = file_path
        .split('/')
        .map(percent_encode_component)
        .collect::<Vec<_>>()
        .join("/");
    let mut out = vec![join_url(&seed.url, &enc)];
    if !seed.flat && seed.url.ends_with('/') {
        if let Some(tn) = torrent_name.filter(|t| !t.is_empty()) {
            out.push(format!("{}{}/{}", seed.url, percent_encode_component(tn), enc));
        }
    }
    out
}

fn is_win32_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Resolve POSIX relative `name` under `dir`, refusing any path that escapes or
/// hits Win32/NTFS hazards:
/// - empty paths, leading/trailing `/`, any `\`, control chars `0x00..=0x1F`,
/// - any segment that is `""`, `"."`, `".."`, ends with `' '` or `'.'`,
///   contains `:` (blocks `C:foo` drive-relative escape and `file:ads` NTFS ADS),
///   or contains `< > " | ? *`,
/// - any segment whose case-insensitive stem (before first `.`) matches Win32
///   reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`.
pub fn safe_join(dir: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.bytes().any(|b| b <= 0x1F || b == b'\\')
    {
        return None;
    }
    let mut out = dir.to_path_buf();
    for seg in name.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with(' ')
            || seg.ends_with('.')
            || seg
                .bytes()
                .any(|b| matches!(b, b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
            || is_win32_reserved_device_name(seg)
        {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

/// Strictly match HTTPS Hugging Face hosts with no userinfo (`@`).
pub fn is_hf_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    host == "huggingface.co" || host == "hf.co"
}

fn is_blocked_webseed_ipv4(ip: std::net::Ipv4Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return !allow_loopback;
    }
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
}

fn is_blocked_webseed_ip(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_webseed_ipv4(v4, allow_loopback),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_webseed_ipv4(mapped, allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

/// Validate a WebSeed URL before making an outbound HTTP request (SSRF guard).
/// Allows only `http://` or `https://` with no embedded userinfo (`@`), and
/// blocks `localhost`, `.local`, `.internal`, and loopback/private/link-local/
/// unspecified IP literals (as well as DNS resolutions to those ranges when no
/// proxy is configured). Loopback is permitted only when
/// `NF_ALLOW_LOOPBACK_WEBSEEDS=1` is explicitly set (used by offline tests).
pub fn validate_webseed_url(url: &str) -> Result<(), String> {
    let allow_loopback = std::env::var("NF_ALLOW_LOOPBACK_WEBSEEDS").as_deref() == Ok("1");
    validate_webseed_url_with_loopback(url, allow_loopback)
}

pub fn validate_webseed_url_with_loopback(url: &str, allow_loopback: bool) -> Result<(), String> {
    let (default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err(format!("webseed SSRF guard: unsupported URL scheme in {url}"));
    };

    if rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("webseed SSRF guard: invalid control/whitespace in {url}"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("webseed SSRF guard: empty host in {url}"));
    }
    if authority.contains('@') {
        return Err(format!("webseed SSRF guard: userinfo not allowed in {url}"));
    }

    let (raw_host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_bracket.split_once(']') else {
            return Err(format!("webseed SSRF guard: malformed IPv6 host in {url}"));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("webseed SSRF guard: invalid port in {url}"))?
        } else {
            return Err(format!("webseed SSRF guard: malformed authority in {url}"));
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("webseed SSRF guard: invalid port in {url}"))?;
        (h, port)
    } else {
        (authority, default_port)
    };

    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!("webseed SSRF guard: empty host in {url}"));
    }

    if host == "localhost" || host.ends_with(".localhost") {
        if !allow_loopback {
            return Err(format!("webseed SSRF guard: loopback host blocked ({host})"));
        }
        return Ok(());
    }
    if host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata"
        || host == "metadata.google.internal"
    {
        return Err(format!("webseed SSRF guard: private/internal host blocked ({host})"));
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_blocked_webseed_ip(ip, allow_loopback) {
            return Err(format!("webseed SSRF guard: blocked IP address {ip}"));
        }
        return Ok(());
    }

    // Reject obfuscated numeric IPv4 forms (decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`)
    let looks_numeric_ipv4 = host
        .split('.')
        .all(|seg| !seg.is_empty() && (seg.starts_with("0x") || seg.chars().all(|c| c.is_ascii_digit())));
    if looks_numeric_ipv4 {
        return Err(format!("webseed SSRF guard: ambiguous numeric host blocked ({host})"));
    }

    // When not routing through a proxy, check DNS resolutions against blocked ranges.
    if active_http_proxy().is_none() {
        use std::net::ToSocketAddrs;
        if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
            for addr in addrs {
                if is_blocked_webseed_ip(addr.ip(), allow_loopback) {
                    return Err(format!(
                        "webseed SSRF guard: host {host} resolved to blocked IP {}",
                        addr.ip()
                    ));
                }
            }
        }
    }

    Ok(())
}

fn resolve_redirect_url(current: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    let (scheme, rest) = current
        .split_once("://")
        .ok_or_else(|| format!("invalid base url {current}"))?;
    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if loc.starts_with('/') {
        Ok(format!("{scheme}://{authority}{loc}"))
    } else {
        let base_path = rest.split(['?', '#']).next().unwrap_or("");
        let dir = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        Ok(format!("{scheme}://{dir}{loc}"))
    }
}

/// Perform an SSRF-validated HTTP GET (following up to 5 validated redirects and
/// forwarding `HF_TOKEN` only to strict HTTPS Hugging Face hosts).
pub fn webseed_get_validated(
    agent: &ureq::Agent,
    url: &str,
    range: Option<&str>,
    accept_identity: bool,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    const MAX_REDIRECTS: usize = 5;
    let mut current = url.to_string();
    for hop in 0..=MAX_REDIRECTS {
        validate_webseed_url(&current)?;
        let mut req = agent
            .get(&current)
            .header("Accept", "*/*")
            .header("User-Agent", crate::update::USER_AGENT);
        if accept_identity {
            req = req.header("Accept-Encoding", "identity");
        }
        if let Some(r) = range {
            req = req.header("Range", r);
        }
        if is_hf_host(&current) {
            if let Some(tok) = hf_token_from_env() {
                req = req.header("Authorization", &format!("Bearer {tok}"));
            }
        }
        let resp = req.call().map_err(|e| format!("http GET {current}: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err(format!("too many redirects for {url}"));
            }
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return Ok(resp);
            };
            current = resolve_redirect_url(&current, loc)?;
            continue;
        }
        return Ok(resp);
    }
    Err(format!("too many redirects for {url}"))
}

fn hf_token_from_env() -> Option<String> {
    std::env::var("HF_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HUGGING_FACE_HUB_TOKEN").ok().filter(|s| !s.trim().is_empty()))
}

fn webseed_conns_from_env() -> usize {
    std::env::var("NF_WEBSEED_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(8)
        .clamp(1, 16)
}

fn webseed_chunk_bytes_from_env() -> u64 {
    if let Ok(v) = std::env::var("NF_WEBSEED_CHUNK_BYTES") {
        if let Ok(b) = v.trim().parse::<u64>() {
            return b.clamp(64 * 1024, 64 * 1024 * 1024);
        }
    }
    let mb = std::env::var("NF_WEBSEED_CHUNK_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(8)
        .clamp(1, 64);
    mb * 1024 * 1024
}

fn webseed_min_parallel_bytes() -> u64 {
    std::env::var("NF_WEBSEED_MIN_PARALLEL_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(16 * 1024 * 1024)
}

fn progress_enabled(total_hint: u64) -> bool {
    if let Ok(v) = std::env::var("NF_PROGRESS") {
        let l = v.trim().to_ascii_lowercase();
        if matches!(l.as_str(), "0" | "false" | "off" | "no") {
            return false;
        }
        if matches!(l.as_str(), "1" | "true" | "on" | "yes") {
            return true;
        }
    }
    total_hint >= 1024 * 1024
}

fn fmt_bytes_short(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GIB {
        format!("{:.2} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{b} B")
    }
}

fn fmt_eta(secs: f64) -> String {
    if !secs.is_finite() || secs <= 0.0 {
        return "0s".to_string();
    }
    let s = secs.round() as u64;
    if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn log_stderr_line(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{line}");
    let _ = err.flush();
}

/// Parse total entity length from `Content-Range: bytes 0-0/12345`.
fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_part) = header_val.trim().rsplit_once('/')?;
    if total_part == "*" {
        return None;
    }
    total_part.trim().parse::<u64>().ok()
}

fn active_http_proxy() -> Option<ureq::Proxy> {
    if let Some(v) = nf_core::relay::effective_nostr_proxy() {
        let norm = v.replace("socks5h://", "socks5://");
        if let Ok(p) = ureq::Proxy::new(&norm) {
            return Some(p);
        }
    }
    for k in ["ALL_PROXY", "all_proxy"] {
        if let Ok(v) = std::env::var(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                let norm = trimmed.replace("socks5h://", "socks5://");
                if let Ok(p) = ureq::Proxy::new(&norm) {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn build_webseed_agent() -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_per_call(Some(Duration::from_secs(180)));
    if let Some(p) = active_http_proxy() {
        builder = builder.proxy(Some(p));
    }
    ureq::Agent::new_with_config(builder.build())
}

/// Agent for single-stream full-file downloads: connect/header timeouts only
/// (no `timeout_per_call`, which would otherwise kill multi-GiB streams at 180s).
fn build_streaming_agent() -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)));
    if let Some(p) = active_http_proxy() {
        builder = builder.proxy(Some(p));
    }
    ureq::Agent::new_with_config(builder.build())
}

fn write_at_offset(file: &std::sync::Mutex<std::fs::File>, offset: u64, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let f = file.lock().unwrap();
        f.write_all_at(data, offset)
    }
    #[cfg(not(unix))]
    {
        use std::io::Seek;
        let mut f = file.lock().unwrap();
        f.seek(std::io::SeekFrom::Start(offset))?;
        f.write_all(data)
    }
}

/// Probe `Range: bytes=0-0` to discover total size and confirm byte-range support.
/// Retries up to 3 times on transient transport / 5xx / 429 errors so a brief
/// proxy hiccup does not downgrade a multi-GiB shard to single-stream fallback.
fn probe_range_total(agent: &ureq::Agent, url: &str) -> Option<u64> {
    for attempt in 0..3u32 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(500 * attempt as u64));
        }
        match webseed_get_validated(agent, url, Some("bytes=0-0"), true) {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status == 206 {
                    let cr = resp.headers().get("content-range")?.to_str().ok()?;
                    return parse_content_range_total(cr);
                }
                // Definitive non-Range response (e.g. 200 OK or 4xx): do not retry.
                if (200..500).contains(&status) && status != 429 {
                    return None;
                }
            }
            Err(_) => continue,
        }
    }
    None
}

const BITMAP_MAGIC: &[u8; 5] = b"NFCH1";
const BITMAP_HEADER_LEN: usize = 21; // 5 magic + 8 BE total_size + 8 BE chunk_bytes

fn read_chunk_bitmap(path: &Path, total_size: u64, chunk_bytes: u64, num_chunks: usize) -> Option<Vec<u8>> {
    let raw = std::fs::read(path).ok()?;
    // Preferred unified format shared with nf-go: "NFCH1" + u64 BE total + u64 BE chunk + bitmap
    if raw.len() == BITMAP_HEADER_LEN + num_chunks && &raw[..5] == BITMAP_MAGIC {
        let got_total = u64::from_be_bytes(raw[5..13].try_into().ok()?);
        let got_chunk = u64::from_be_bytes(raw[13..21].try_into().ok()?);
        if got_total == total_size && got_chunk == chunk_bytes {
            return Some(raw[BITMAP_HEADER_LEN..].to_vec());
        }
        return None;
    }
    // Backward compatibility with nf-rs v0.1.1 / v0.1.2 raw num_chunks-byte bitmaps
    if raw.len() == num_chunks {
        return Some(raw);
    }
    None
}

fn write_chunk_bitmap(path: &Path, total_size: u64, chunk_bytes: u64, bitmap: &[u8]) {
    let mut out = Vec::with_capacity(BITMAP_HEADER_LEN + bitmap.len());
    out.extend_from_slice(BITMAP_MAGIC);
    out.extend_from_slice(&total_size.to_be_bytes());
    out.extend_from_slice(&chunk_bytes.to_be_bytes());
    out.extend_from_slice(bitmap);
    let _ = std::fs::write(path, &out);
}

fn download_file_http_parallel(
    agent: &ureq::Agent,
    url: &str,
    dest: &Path,
    part: &Path,
    expected_sha256: &str,
    total_size: u64,
    conns: usize,
    chunk_bytes: u64,
) -> Result<HttpFileOutcome, String> {
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let mut chunks_os = part.as_os_str().to_os_string();
    chunks_os.push(".chunks");
    let chunks_path = PathBuf::from(chunks_os);

    let num_chunks = ((total_size + chunk_bytes - 1) / chunk_bytes) as usize;
    let file_label = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    // Load or initialize resumable chunk bitmap + pre-sized `.part` file.
    // If a legacy sequential `.part` exists (0 < len < total_size, no `.part.chunks`),
    // preserve all complete contiguous chunks from byte 0 before extending `.part`.
    let existing_part_len = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    let part_matches_size = existing_part_len == total_size;
    let bitmap = if part_matches_size {
        read_chunk_bitmap(&chunks_path, total_size, chunk_bytes, num_chunks)
            .unwrap_or_else(|| vec![0u8; num_chunks])
    } else if existing_part_len > 0 && existing_part_len < total_size && !chunks_path.exists() {
        let mut bm = vec![0u8; num_chunks];
        let complete = ((existing_part_len / chunk_bytes) as usize).min(num_chunks);
        for b in bm.iter_mut().take(complete) {
            *b = 1;
        }
        bm
    } else {
        vec![0u8; num_chunks]
    };

    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(part)
        .map_err(|e| format!("open {}: {e}", part.display()))?;
    if !part_matches_size {
        file.set_len(total_size)
            .map_err(|e| format!("set_len {}: {e}", part.display()))?;
    }
    write_chunk_bitmap(&chunks_path, total_size, chunk_bytes, &bitmap);

    let pending: Vec<usize> = bitmap
        .iter()
        .enumerate()
        .filter_map(|(i, &done)| if done == 0 { Some(i) } else { None })
        .collect();
    let already_done_chunks = num_chunks - pending.len();
    let already_done_bytes: u64 = (0..num_chunks)
        .filter(|&i| bitmap[i] != 0)
        .map(|i| {
            let start = (i as u64) * chunk_bytes;
            (total_size - start).min(chunk_bytes)
        })
        .sum();

    let show_progress = progress_enabled(total_size);
    let worker_count = conns.min(pending.len().max(1));
    if show_progress {
        if already_done_chunks > 0 {
            log_stderr_line(&format!(
                "[nf] resuming {} ({}) via http ({} streams, {}/{} chunks cached)…",
                file_label,
                fmt_bytes_short(total_size),
                worker_count,
                already_done_chunks,
                num_chunks
            ));
        } else {
            log_stderr_line(&format!(
                "[nf] pulling {} ({}) via http ({} streams)…",
                file_label,
                fmt_bytes_short(total_size),
                worker_count
            ));
        }
    }

    let started = Instant::now();
    let bytes_done = Arc::new(AtomicU64::new(already_done_bytes));
    let next_pos = Arc::new(AtomicUsize::new(0));
    let aborted = Arc::new(AtomicBool::new(false));
    let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let out_file = Arc::new(Mutex::new(file));
    let bitmap_state = Arc::new(Mutex::new(bitmap));
    let last_log = Arc::new(Mutex::new(Instant::now()));
    let pending = Arc::new(pending);

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let agent = agent.clone();
            let pending = pending.clone();
            let next_pos = next_pos.clone();
            let aborted = aborted.clone();
            let first_err = first_err.clone();
            let out_file = out_file.clone();
            let bitmap_state = bitmap_state.clone();
            let bytes_done = bytes_done.clone();
            let last_log = last_log.clone();
            let chunks_path = chunks_path.clone();
            let file_label = file_label.clone();
            scope.spawn(move || {
                loop {
                    if aborted.load(Ordering::Relaxed) {
                        return;
                    }
                    let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                    if pos >= pending.len() {
                        return;
                    }
                    let idx = pending[pos];
                    let start = (idx as u64) * chunk_bytes;
                    let end = (start + chunk_bytes - 1).min(total_size - 1);
                    let want_len = (end - start + 1) as usize;

                    let mut chunk_buf: Option<Vec<u8>> = None;
                    let mut last_attempt_err = String::new();
                    for attempt in 1..=6u32 {
                        if aborted.load(Ordering::Relaxed) {
                            return;
                        }
                        let range_hdr = format!("bytes={start}-{end}");
                        match webseed_get_validated(&agent, url, Some(&range_hdr), true) {
                            Ok(mut resp) => {
                                let st = resp.status().as_u16();
                                if st != 206 && !(st == 200 && start == 0 && want_len as u64 == total_size) {
                                    last_attempt_err = format!("HTTP {st} for chunk {idx} ({url})");
                                } else {
                                    let mut buf = Vec::with_capacity(want_len);
                                    let mut reader = resp.body_mut().as_reader();
                                    let mut tmp = [0u8; 64 * 1024];
                                    let mut read_ok = true;
                                    loop {
                                        match reader.read(&mut tmp) {
                                            Ok(0) => break,
                                            Ok(n) => {
                                                buf.extend_from_slice(&tmp[..n]);
                                                let done_now =
                                                    bytes_done.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                                                if show_progress {
                                                    if let Ok(mut lg) = last_log.try_lock() {
                                                        if lg.elapsed() >= Duration::from_secs(5) {
                                                            *lg = Instant::now();
                                                            let elapsed = started.elapsed().as_secs_f64().max(0.001);
                                                            let session_bytes = done_now.saturating_sub(already_done_bytes);
                                                            let rate = session_bytes as f64 / elapsed;
                                                            let pct = (done_now as f64 / total_size.max(1) as f64) * 100.0;
                                                            let eta = if rate > 1.0 {
                                                                total_size.saturating_sub(done_now) as f64 / rate
                                                            } else {
                                                                0.0
                                                            };
                                                            log_stderr_line(&format!(
                                                                "[nf] {}: {} / {} ({:.1}%) · {}/s · ETA {}",
                                                                file_label,
                                                                fmt_bytes_short(done_now),
                                                                fmt_bytes_short(total_size),
                                                                pct.min(100.0),
                                                                fmt_bytes_short(rate as u64),
                                                                fmt_eta(eta)
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                // Roll back bytes counted for this failed partial attempt
                                                bytes_done.fetch_sub(buf.len() as u64, Ordering::Relaxed);
                                                last_attempt_err = format!("read chunk {idx}: {e}");
                                                read_ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if read_ok && buf.len() == want_len {
                                        chunk_buf = Some(buf);
                                        break;
                                    } else if read_ok {
                                        bytes_done.fetch_sub(buf.len() as u64, Ordering::Relaxed);
                                        last_attempt_err = format!(
                                            "short chunk {idx}: got {} bytes, want {want_len}",
                                            buf.len()
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                last_attempt_err = format!("http GET chunk {idx} {url}: {e}");
                            }
                        }
                        if attempt < 6 {
                            std::thread::sleep(Duration::from_millis((1000u64 * attempt as u64).min(10_000)));
                        }
                    }

                    let Some(data) = chunk_buf else {
                        aborted.store(true, Ordering::Relaxed);
                        let mut slot = first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(last_attempt_err);
                        }
                        return;
                    };

                    if let Err(e) = write_at_offset(&out_file, start, &data) {
                        aborted.store(true, Ordering::Relaxed);
                        let mut slot = first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("write chunk {idx}: {e}"));
                        }
                        return;
                    }

                    let mut bm = bitmap_state.lock().unwrap();
                    bm[idx] = 1;
                    write_chunk_bitmap(&chunks_path, total_size, chunk_bytes, &bm);
                }
            });
        }
    });

    if let Some(err) = first_err.lock().unwrap().take() {
        return Err(err);
    }
    out_file
        .lock()
        .unwrap()
        .flush()
        .map_err(|e| format!("flush {}: {e}", part.display()))?;
    drop(out_file);

    let actual = nf_core::verify::sha256_file(part.to_string_lossy().as_ref())
        .map_err(|e| format!("sha256 {}: {e}", part.display()))?;
    if actual == expected_sha256.to_lowercase() {
        let _ = std::fs::remove_file(&chunks_path);
        crate::util::atomic_rename_retry(part, dest)
            .map_err(|e| format!("rename to {}: {e}", dest.display()))?;
        if show_progress {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let session_bytes = total_size.saturating_sub(already_done_bytes);
            let rate = session_bytes as f64 / elapsed;
            log_stderr_line(&format!(
                "[nf] verified {} ({} in {:.1}s · {}/s · sha256 ok)",
                file_label,
                fmt_bytes_short(total_size),
                elapsed,
                fmt_bytes_short(rate as u64)
            ));
        }
        Ok(HttpFileOutcome {
            verified: true,
            size: total_size,
        })
    } else {
        let _ = std::fs::remove_file(part);
        let _ = std::fs::remove_file(&chunks_path);
        Ok(HttpFileOutcome {
            verified: false,
            size: total_size,
        })
    }
}

/// Streaming HTTP(S) download of one file with parallel `Range` chunking for
/// large files (`NF_WEBSEED_CONNS`, default 8 × 8 MiB), resumable `.part` +
/// `.part.chunks` state, live stderr progress, and SHA-256 verification before
/// atomic rename. A tampered body leaves no `.part` behind so the next mirror
/// starts clean.
pub fn download_file_http(url: &str, dest: &Path, expected_sha256: &str) -> Result<HttpFileOutcome, String> {
    download_file_http_sized(url, dest, expected_sha256, None)
}

/// Like [`download_file_http`], using `expected_size` to skip the `Range: bytes=0-0`
/// probe for small files (< `NF_WEBSEED_MIN_PARALLEL_BYTES`, default 16 MiB).
pub fn download_file_http_sized(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
) -> Result<HttpFileOutcome, String> {
    use sha2::{Digest, Sha256};

    validate_webseed_url(url)?;

    let mut part_os = dest.as_os_str().to_os_string();
    part_os.push(".part");
    let part = PathBuf::from(part_os);
    if let Some(parent) = part.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    let agent = build_webseed_agent();
    let conns = webseed_conns_from_env();
    let min_parallel = webseed_min_parallel_bytes();
    let should_try_parallel = conns > 1
        && match expected_size {
            Some(sz) => sz >= min_parallel,
            None => false,
        };
    if should_try_parallel {
        if let Some(total_size) = probe_range_total(&agent, url) {
            if total_size >= min_parallel {
                let chunk_bytes = webseed_chunk_bytes_from_env();
                return download_file_http_parallel(
                    &agent,
                    url,
                    dest,
                    &part,
                    expected_sha256,
                    total_size,
                    conns,
                    chunk_bytes,
                );
            }
        }
    }

    let stream_agent = build_streaming_agent();
    let mut existing_len = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if existing_len > 0 {
        if let Some(sz) = expected_size {
            if existing_len >= sz {
                if existing_len == sz {
                    if let Ok(actual) = nf_core::verify::sha256_file(&part.to_string_lossy()) {
                        if actual.eq_ignore_ascii_case(expected_sha256) {
                            crate::util::atomic_rename_retry(&part, dest)
                                .map_err(|e| format!("rename {}: {e}", dest.display()))?;
                            return Ok(HttpFileOutcome {
                                verified: true,
                                size: existing_len,
                            });
                        }
                    }
                }
                let _ = std::fs::remove_file(&part);
                existing_len = 0;
            }
        }
    }

    let make_req = |offset: u64| {
        let range = if offset > 0 {
            Some(format!("bytes={offset}-"))
        } else {
            None
        };
        webseed_get_validated(&stream_agent, url, range.as_deref(), false)
    };

    let mut resp = make_req(existing_len)?;
    let mut status = resp.status().as_u16();
    if existing_len > 0 && status == 416 {
        if let Ok(actual) = nf_core::verify::sha256_file(&part.to_string_lossy()) {
            if actual.eq_ignore_ascii_case(expected_sha256)
                && expected_size.map(|sz| sz == existing_len).unwrap_or(true)
            {
                crate::util::atomic_rename_retry(&part, dest)
                    .map_err(|e| format!("rename {}: {e}", dest.display()))?;
                return Ok(HttpFileOutcome {
                    verified: true,
                    size: existing_len,
                });
            }
        }
        let _ = std::fs::remove_file(&part);
        existing_len = 0;
        resp = make_req(0)?;
        status = resp.status().as_u16();
    }
    if status != 200 && status != 206 {
        return Err(format!("HTTP {status} for {url}"));
    }

    let expected_total: Option<u64> = resp
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total)
        .or_else(|| {
            resp.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .map(|cl| if status == 206 { cl + existing_len } else { cl })
        });

    // Resume only when the server honoured Range (206); a 200 restarts cleanly.
    let resume = existing_len > 0 && status == 206;
    let mut hasher = Sha256::new();
    let mut total_size: u64 = 0;

    if resume {
        let mut prev = std::fs::File::open(&part).map_err(|e| format!("open {}: {e}", part.display()))?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = prev.read(&mut buf).map_err(|e| format!("read {}: {e}", part.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total_size += n as u64;
        }
    }

    let mut out = if resume {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .map_err(|e| format!("open append {}: {e}", part.display()))?
    } else {
        std::fs::File::create(&part).map_err(|e| format!("create {}: {e}", part.display()))?
    };

    let show_progress = progress_enabled(expected_total.unwrap_or(0));
    let file_label = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    let started = Instant::now();
    let start_bytes = total_size;
    let mut last_log = Instant::now();
    if show_progress {
        log_stderr_line(&format!(
            "[nf] pulling {} ({}) via http (1 stream)…",
            file_label,
            expected_total
                .map(fmt_bytes_short)
                .unwrap_or_else(|| "unknown".into())
        ));
    }

    let mut reader = resp.body_mut().as_reader();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("read {url}: {e}"))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| format!("write {}: {e}", part.display()))?;
        hasher.update(&buf[..n]);
        total_size += n as u64;
        if show_progress && last_log.elapsed() >= Duration::from_secs(5) {
            last_log = Instant::now();
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let rate = (total_size.saturating_sub(start_bytes)) as f64 / elapsed;
            if let Some(tot) = expected_total {
                let pct = (total_size as f64 / tot.max(1) as f64) * 100.0;
                let eta = if rate > 1.0 {
                    tot.saturating_sub(total_size) as f64 / rate
                } else {
                    0.0
                };
                log_stderr_line(&format!(
                    "[nf] {}: {} / {} ({:.1}%) · {}/s · ETA {}",
                    file_label,
                    fmt_bytes_short(total_size),
                    fmt_bytes_short(tot),
                    pct.min(100.0),
                    fmt_bytes_short(rate as u64),
                    fmt_eta(eta)
                ));
            } else {
                log_stderr_line(&format!(
                    "[nf] {}: {} · {}/s",
                    file_label,
                    fmt_bytes_short(total_size),
                    fmt_bytes_short(rate as u64)
                ));
            }
        }
    }
    out.flush().map_err(|e| format!("flush {}: {e}", part.display()))?;
    drop(out);

    let actual = hex::encode(hasher.finalize());
    if actual == expected_sha256.to_lowercase() {
        crate::util::atomic_rename_retry(&part, dest)
            .map_err(|e| format!("rename to {}: {e}", dest.display()))?;
        if show_progress {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let rate = (total_size.saturating_sub(start_bytes)) as f64 / elapsed;
            log_stderr_line(&format!(
                "[nf] verified {} ({} in {:.1}s · {}/s · sha256 ok)",
                file_label,
                fmt_bytes_short(total_size),
                elapsed,
                fmt_bytes_short(rate as u64)
            ));
        }
        Ok(HttpFileOutcome { verified: true, size: total_size })
    } else {
        let _ = std::fs::remove_file(&part);
        Ok(HttpFileOutcome { verified: false, size: total_size })
    }
}

/// Engine name reported in the p2p object (parity of the reference
/// `engine.name`; cross_seed.rs reports the same "webtorrent" name).
pub const ENGINE_NAME: &str = "webtorrent";

/// Seeding stop reason (parity of seedUntil() in download.ts:396-436): the
/// ratio is checked first, then the time policy, otherwise "stopped".
pub fn seed_stop_reason(policy: &crate::util::SeedPolicy, ratio: f64) -> &'static str {
    if policy.ratio.map_or(false, |r| ratio >= r) {
        "ratio"
    } else if policy.time_ms.is_some() {
        "time"
    } else {
        "stopped"
    }
}

/// The `seeded` line (download.ts:624): {ok:true, seeded:true, infoHash,
/// reason, uploaded, ratio, seededMs}.
pub fn seed_line_json(
    info_hash: &str,
    policy: &crate::util::SeedPolicy,
    stats: &engine::SeedStats,
) -> Value {
    json!({
        "ok": true,
        "seeded": true,
        "infoHash": info_hash,
        "reason": seed_stop_reason(policy, stats.ratio),
        "uploaded": stats.uploaded,
        "ratio": stats.ratio,
        "seededMs": stats.seeded_ms,
    })
}

fn base_name(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_string()
}

/// `-00001-of-<digits>.gguf` split-shard suffix (run.ts:118 regex).
fn ends_with_shard_00001(name: &str) -> bool {
    let l = name.to_lowercase();
    let Some(i) = l.find("-00001-of-") else { return false };
    let tail = &l[i + "-00001-of-".len()..];
    match tail.strip_suffix(".gguf") {
        Some(digits) => !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// mlx repo detection (run.ts:128-132): an mlx format, or a `\bmlx\b` word
/// in the model id or title.
fn is_mlx_repo(ev: &nf_core::nip35::ParsedModelEvent) -> bool {
    if ev.formats.iter().any(|f| f.eq_ignore_ascii_case("mlx")) {
        return true;
    }
    let has_word = |s: &str| {
        s.split(|c: char| !c.is_alphanumeric())
            .any(|tok| tok.eq_ignore_ascii_case("mlx"))
    };
    has_word(&ev.model_id) || has_word(&ev.title)
}

/// Pick the best GGUF file (run.ts:95-126): skip mmproj helpers, prefer the
/// first split shard, then the quant preference list, then the largest file.
fn pick_gguf_file(
    files: &[nf_core::nip35::ParsedModelFile],
    explicit: Option<&str>,
) -> Result<Option<String>, String> {
    let ggufs: Vec<&nf_core::nip35::ParsedModelFile> = files
        .iter()
        .filter(|f| f.name.to_lowercase().ends_with(".gguf"))
        .collect();
    if ggufs.is_empty() {
        return Ok(None);
    }
    if let Some(explicit) = explicit {
        let clean = explicit.trim().to_lowercase();
        if let Some(f) = ggufs.iter().find(|f| {
            f.name.to_lowercase() == clean || base_name(&f.name).to_lowercase() == clean
        }) {
            return Ok(Some(f.name.clone()));
        }
        if let Some(f) = ggufs.iter().find(|f| f.name.to_lowercase().contains(&clean)) {
            return Ok(Some(f.name.clone()));
        }
        let names: Vec<&str> = ggufs.iter().map(|f| f.name.as_str()).collect();
        return Err(format!(
            "run: --file \"{}\" not found among GGUF files: {}",
            explicit,
            names.join(", ")
        ));
    }
    // Filter out multimodal projector files unless they are the only GGUFs
    let primary: Vec<&nf_core::nip35::ParsedModelFile> = ggufs
        .iter()
        .copied()
        .filter(|f| !base_name(&f.name).to_lowercase().contains("mmproj"))
        .collect();
    let pool: &[&nf_core::nip35::ParsedModelFile] =
        if primary.is_empty() { ggufs.as_slice() } else { primary.as_slice() };
    // For split GGUFs (model-00001-of-00004.gguf) always pick shard 00001
    let first_splits: Vec<&nf_core::nip35::ParsedModelFile> = pool
        .iter()
        .copied()
        .filter(|f| ends_with_shard_00001(&f.name))
        .collect();
    let candidates: &[&nf_core::nip35::ParsedModelFile] =
        if first_splits.is_empty() { pool } else { first_splits.as_slice() };
    for pref in ["q4_k_m", "iq4_nl", "iq4_xs", "q5_k_m", "q6_k", "q8_0", "q4_0"] {
        if let Some(f) = candidates
            .iter()
            .find(|f| f.name.to_lowercase().contains(pref))
        {
            return Ok(Some(f.name.clone()));
        }
    }
    Ok(Some(
        candidates
            .iter()
            .max_by_key(|f| f.size)
            .map(|f| f.name.clone())
            .unwrap_or_default(),
    ))
}

/// Local inference runtime plan (parity of RuntimePlan in run.ts:61-69).
struct RuntimePlan {
    runtime: String,
    bin: String,
    resolved_bin: PathBuf,
    args: Vec<String>,
    entrypoint: String,
    endpoint: Option<String>,
    ollama_model_name: Option<String>,
    ollama_modelfile_path: Option<PathBuf>,
}

/// Cross-platform `which`-style executable lookup using `std::env::split_paths`
/// (supports `;` + `PATHEXT` + `%LOCALAPPDATA%\Programs\Ollama\ollama.exe` on Windows).
pub fn find_bin(bin: &str) -> Option<PathBuf> {
    if bin.is_empty() {
        return None;
    }
    let is_exec = |cand: &Path| -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(cand)
                .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(cand).map(|m| m.is_file()).unwrap_or(false)
        }
    };

    #[cfg(windows)]
    let win_exts: Vec<String> = {
        let raw = std::env::var("PATHEXT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string());
        raw.split(';')
            .map(|e| e.trim())
            .filter(|e| !e.is_empty())
            .map(|e| {
                if e.starts_with('.') {
                    e.to_string()
                } else {
                    format!(".{e}")
                }
            })
            .collect()
    };

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            #[cfg(windows)]
            {
                if Path::new(bin).extension().is_some() {
                    let exact = dir.join(bin);
                    if is_exec(&exact) {
                        return Some(exact);
                    }
                }
                for ext in &win_exts {
                    let cand = dir.join(format!("{bin}{ext}"));
                    if is_exec(&cand) {
                        return Some(cand);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let cand = dir.join(bin);
                if is_exec(&cand) {
                    return Some(cand);
                }
            }
        }
    }

    #[cfg(windows)]
    if bin.eq_ignore_ascii_case("ollama") || bin.eq_ignore_ascii_case("ollama.exe") {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let fallback = PathBuf::from(local)
                .join("Programs")
                .join("Ollama")
                .join("ollama.exe");
            if is_exec(&fallback) {
                return Some(fallback);
            }
        }
    }

    None
}

/// `which`-style PATH presence check (run.ts:78-82).
fn has_bin(bin: &str) -> bool {
    find_bin(bin).is_some()
}

fn spawn_runtime_status(
    resolved_bin: &Path,
    args: &[String],
    cwd: &Path,
) -> std::io::Result<std::process::ExitStatus> {
    std::process::Command::new(resolved_bin)
        .args(args)
        .current_dir(cwd)
        .status()
}

/// ollama model slug (run.ts:187).
fn sanitize_slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Plan which local inference runtime + argv to launch for a verified model
/// directory (parity of planRuntime, run.ts:135-281).
fn plan_runtime(
    ev: &nf_core::nip35::ParsedModelEvent,
    model_dir: &Path,
    input: &RunInput,
) -> Result<(Option<RuntimePlan>, String, Vec<String>), String> {
    let host = input.host.clone().unwrap_or_else(|| "127.0.0.1".to_string());
    let port = input.port.unwrap_or(8080);
    let extra = input.extra_args.clone();

    let gguf_rel = pick_gguf_file(&ev.files, input.file.as_deref())?;
    let has_safetensors = ev
        .files
        .iter()
        .any(|f| f.name.to_lowercase().ends_with(".safetensors"));
    let mlx = is_mlx_repo(ev);

    let kind: String = if gguf_rel.is_some() {
        "gguf".into()
    } else if mlx {
        "mlx".into()
    } else if has_safetensors {
        "safetensors".into()
    } else {
        "unknown".into()
    };

    let make_gguf_plan = |rt: &str| -> Option<RuntimePlan> {
        let rel = gguf_rel.clone()?;
        let gguf_abs = safe_join(model_dir, &rel)?;
        let mut args: Vec<String> = vec!["-m".into(), gguf_abs.to_string_lossy().to_string()];
        match rt {
            "llama-server" => args
                .extend(["--host".into(), host.clone(), "--port".into(), port.to_string()]),
            "llama-cli" => args.push("-cnv".into()),
            _ => {}
        }
        args.extend(extra.iter().cloned());
        let slug = format!(
            "nf-{}-{}",
            sanitize_slug(&ev.model_id.to_lowercase()),
            ev.info_hash_hex.chars().take(8).collect::<String>()
        );
        let resolved_bin = find_bin(rt).unwrap_or_else(|| PathBuf::from(rt));
        Some(RuntimePlan {
            runtime: rt.into(),
            bin: rt.into(),
            resolved_bin,
            args,
            entrypoint: gguf_abs.to_string_lossy().to_string(),
            endpoint: if rt == "llama-server" {
                Some(format!("http://{host}:{port}/v1"))
            } else {
                None
            },
            ollama_model_name: if rt == "ollama" { Some(slug) } else { None },
            ollama_modelfile_path: if rt == "ollama" {
                Some(model_dir.join(".Modelfile.nostrface"))
            } else {
                None
            },
        })
    };

    let make_mlx_plan = || RuntimePlan {
        runtime: "mlx-lm".into(),
        bin: "mlx_lm.server".into(),
        resolved_bin: find_bin("mlx_lm.server").unwrap_or_else(|| PathBuf::from("mlx_lm.server")),
        args: vec![
            "--model".into(),
            model_dir.to_string_lossy().to_string(),
            "--host".into(),
            host.clone(),
            "--port".into(),
            port.to_string(),
        ],
        entrypoint: model_dir.to_string_lossy().to_string(),
        endpoint: Some(format!("http://{host}:{port}/v1")),
        ollama_model_name: None,
        ollama_modelfile_path: None,
    };

    let make_vllm_plan = || RuntimePlan {
        runtime: "vllm".into(),
        bin: "vllm".into(),
        resolved_bin: find_bin("vllm").unwrap_or_else(|| PathBuf::from("vllm")),
        args: vec![
            "serve".into(),
            model_dir.to_string_lossy().to_string(),
            "--host".into(),
            host.clone(),
            "--port".into(),
            port.to_string(),
        ],
        entrypoint: model_dir.to_string_lossy().to_string(),
        endpoint: Some(format!("http://{host}:{port}/v1")),
        ollama_model_name: None,
        ollama_modelfile_path: None,
    };

    let wanted = input.runtime.as_str();
    if wanted != "auto" {
        if matches!(wanted, "llama-server" | "llama-cli" | "ollama") {
            if gguf_rel.is_none() {
                return Err(format!(
                    "run: --runtime {wanted} requires a GGUF model, but {} has no .gguf files",
                    ev.model_id
                ));
            }
            if !has_bin(wanted) {
                return Err(format!("run: requested runtime \"{wanted}\" was not found in PATH"));
            }
            return Ok((make_gguf_plan(wanted), kind, Vec::new()));
        }
        if wanted == "mlx-lm" {
            if !has_bin("mlx_lm.server") {
                return Err("run: requested runtime \"mlx_lm.server\" was not found in PATH".into());
            }
            return Ok((Some(make_mlx_plan()), kind, Vec::new()));
        }
        if wanted == "vllm" {
            if !has_bin("vllm") {
                return Err("run: requested runtime \"vllm\" was not found in PATH".into());
            }
            return Ok((Some(make_vllm_plan()), kind, Vec::new()));
        }
    }

    // Auto-detect best installed runtime for the model's format
    if kind == "gguf" {
        let order: [&str; 3] = if input.chat {
            ["llama-cli", "ollama", "llama-server"]
        } else {
            ["llama-server", "llama-cli", "ollama"]
        };
        for rt in order {
            if has_bin(rt) {
                return Ok((make_gguf_plan(rt), kind, Vec::new()));
            }
        }
        return Ok((
            None,
            kind,
            if cfg!(windows) {
                vec![
                    "winget install ggml.llamacpp   # provides llama-server & llama-cli".into(),
                    "winget install Ollama.Ollama   # alternative GGUF runtime (https://ollama.com/download)".into(),
                ]
            } else {
                vec![
                    "brew install llama.cpp   # provides llama-server & llama-cli".into(),
                    "https://ollama.com/download   # alternative GGUF runtime".into(),
                ]
            },
        ));
    }

    if kind == "mlx" {
        if has_bin("mlx_lm.server") {
            return Ok((Some(make_mlx_plan()), kind, Vec::new()));
        }
        return Ok((
            None,
            kind,
            vec!["pip install mlx-lm   # provides mlx_lm.server (Apple Silicon)".into()],
        ));
    }

    if kind == "safetensors" {
        if has_bin("vllm") {
            return Ok((Some(make_vllm_plan()), kind, Vec::new()));
        }
        if cfg!(target_os = "macos") && has_bin("mlx_lm.server") {
            return Ok((Some(make_mlx_plan()), kind, Vec::new()));
        }
        return Ok((
            None,
            kind,
            vec![
                "pip install vllm   # OpenAI-compatible server for safetensors (Linux/CUDA)".into(),
                "pip install mlx-lm   # Apple Silicon server for safetensors/MLX".into(),
            ],
        ));
    }

    Ok((
        None,
        kind,
        vec!["No GGUF, MLX, or safetensors weights detected in this archive.".into()],
    ))
}

/// Re-hash every event file under model_dir against its `sha256` tag
/// (parity of verifyAgainstEvent, download.ts:327-362).
fn verify_against_event_with_git_oids(
    ev: &nf_core::nip35::ParsedModelEvent,
    hf_git_oids: &std::collections::HashMap<String, String>,
    model_dir: &Path,
) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for f in &ev.files {
        let Some(expected) = f.sha256.as_deref() else {
            if !hf_git_oids.is_empty() {
                let git_oid = hf_git_oids.get(&f.name).map(|s| s.as_str());
                let Some(dest) = safe_join(model_dir, &f.name) else {
                    out.push(json!({"name": f.name, "status": "missing", "expected": git_oid, "error": "unsafe path in event"}));
                    continue;
                };
                match std::fs::metadata(&dest) {
                    Ok(st) if st.is_file() => {
                        if let Some(actual_sha) =
                            crate::hf_fallback::verify_local_non_lfs_file(&dest, f.size, git_oid)
                        {
                            out.push(json!({
                                "name": f.name,
                                "status": "verified",
                                "expected": git_oid,
                                "actual": actual_sha,
                                "size": st.len(),
                            }));
                        } else {
                            out.push(json!({
                                "name": f.name,
                                "status": "tampered",
                                "expected": git_oid,
                                "size": st.len(),
                            }));
                        }
                    }
                    _ => out.push(json!({"name": f.name, "status": "missing", "expected": git_oid})),
                }
            } else {
                out.push(json!({"name": f.name, "status": "no-hash-published"}));
            }
            continue;
        };
        let Some(dest) = safe_join(model_dir, &f.name) else {
            out.push(json!({"name": f.name, "status": "missing", "expected": expected, "error": "unsafe path in event"}));
            continue;
        };
        match std::fs::metadata(&dest) {
            Ok(st) if st.is_file() => {
                match nf_core::verify::verify_file(&dest.to_string_lossy(), expected) {
                    Ok(r) => out.push(json!({
                        "name": f.name,
                        "status": if st.len() == f.size { r.status.as_str() } else { "tampered" },
                        "expected": expected,
                        "actual": r.actual,
                        "size": st.len(),
                    })),
                    Err(e) => out.push(json!({
                        "name": f.name,
                        "status": "missing",
                        "expected": expected,
                        "error": e.to_string(),
                    })),
                }
            }
            _ => out.push(json!({"name": f.name, "status": "missing", "expected": expected})),
        }
    }
    out
}

/// allFilesVerified (run.ts:318-320): non-empty and every file verified.
fn all_files_verified(checks: &[Value]) -> bool {
    !checks.is_empty()
        && checks
            .iter()
            .all(|c| c.get("status").and_then(|v| v.as_str()) == Some("verified"))
}

fn command_json(plan: &RuntimePlan) -> Value {
    let mut arr = vec![json!(plan.bin)];
    arr.extend(plan.args.iter().cloned().map(|a| json!(a)));
    Value::Array(arr)
}

/// `nf run` (parity of runModel, run.ts:347-569): resolve the kind-2003
/// manifest (or fall back to Hugging Face Hub when unarchived), verify/pull
/// the weights with SHA-256 + Git-OID gates, plan a local runtime and launch it.
pub fn run_model(input: &RunInput, transport: &dyn RelayTransport, out: &mut dyn Write) -> Res<i32> {
    run_model_with_args(input, None, transport, out)
}

pub fn run_model_with_args(
    input: &RunInput,
    args: Option<&crate::args::ParsedArgs>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let target_trimmed = input.target.trim();
    let target_lower = target_trimmed.to_ascii_lowercase();
    let is_hex = (target_trimmed.len() == 40 || target_trimmed.len() == 64)
        && target_trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let is_oap = nf_core::oap::is_valid_oap_content_id(&target_lower);
    let lookup_id = if !is_hex && !is_oap {
        let (clean, _, _) = crate::hf_fallback::normalize_hf_target(target_trimmed, args);
        if clean.is_empty() {
            target_trimmed.to_string()
        } else {
            clean
        }
    } else {
        target_trimmed.to_string()
    };

    let mut relay_err: Option<String> = None;
    let events = if is_oap {
        match resolve_event_owned(
            &target_lower,
            input.revision.as_deref(),
            &input.authors,
            &input.relays,
            transport,
        ) {
            Ok(event) => vec![event],
            Err(error) => {
                write_json_pretty(out, &error);
                return Ok(1);
            }
        }
    } else {
        match query_model_events(transport, &input.relays, json!({}), 30_000) {
            Ok(evs) => evs,
            Err(e) => {
                if is_hex
                    || !input.authors.is_empty()
                    || !crate::hf_fallback::can_use_upstream(args, Some(transport))
                {
                    return Err(format!("run: query relays: {e}").into());
                }
                relay_err = Some(e);
                Vec::new()
            }
        }
    };

    let mut hf_imp: Option<nf_core::hf::HfImport> = None;
    let mut hf_git_oids: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    let author_set: std::collections::HashSet<String> = input
        .authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();
    if !input.authors.is_empty() && author_set.is_empty() {
        return Err("run: invalid --author pubkey (expected 64-char hex or npub1...)".into());
    }

    let found_relay = events
        .into_iter()
        .filter(|e| {
            if is_hex {
                e.info_hash_hex.eq_ignore_ascii_case(target_trimmed)
                    || e.info_hash_v2
                        .as_deref()
                        .map(|v2| v2.eq_ignore_ascii_case(target_trimmed))
                        .unwrap_or(false)
            } else if is_oap {
                e.oap_content_id
                    .as_deref()
                    .map(|id| id.eq_ignore_ascii_case(&target_lower))
                    .unwrap_or(false)
            } else {
                e.model_id == lookup_id
            }
        })
        .filter(|e| {
            if author_set.is_empty() {
                true
            } else {
                author_set.contains(&e.event.pubkey.to_ascii_lowercase())
            }
        })
        .filter(|e| match input.revision.as_deref() {
            Some(rev) => match e.revision.as_deref() {
                Some(er) => {
                    er.eq_ignore_ascii_case(rev)
                        || (rev.len() >= 7
                            && er.to_ascii_lowercase().starts_with(&rev.to_ascii_lowercase()))
                }
                None => false,
            },
            None => true,
        })
        .max_by_key(|e| {
            let official_rank = if author_set.is_empty()
                && e.event.pubkey.eq_ignore_ascii_case(OFFICIAL_NOSTRFACE_PUBKEY)
            {
                1u8
            } else {
                0u8
            };
            (official_rank, e.event.created_at)
        });

    let mut parsed_owned = match found_relay {
        Some(ev) => ev,
        None => {
            if !is_hex
                && !is_oap
                && input.authors.is_empty()
                && crate::hf_fallback::can_use_upstream(args, Some(transport))
            {
                if let Ok(imp) = crate::hf_fallback::fetch_hf_upstream_repo(
                    target_trimmed,
                    input.revision.as_deref(),
                    false,
                    args,
                ) {
                    let (synth, oids) = crate::hf_fallback::hf_import_to_synthetic_event(&imp);
                    hf_imp = Some(imp);
                    hf_git_oids = oids;
                    synth
                } else if let Some(e) = relay_err {
                    return Err(format!("run: query relays: {e}").into());
                } else {
                    write_json_pretty(
                        out,
                        &json!({
                            "ok": false,
                            "error": format!("model not found on configured relays: {}", input.target),
                            "relays": input.relays,
                        }),
                    );
                    return Ok(1);
                }
            } else if let Some(e) = relay_err {
                return Err(format!("run: query relays: {e}").into());
            } else {
                write_json_pretty(
                    out,
                    &json!({
                        "ok": false,
                        "error": format!("model not found on configured relays: {}", input.target),
                        "relays": input.relays,
                    }),
                );
                return Ok(1);
            }
        }
    };

    if parsed_owned.model_type.as_str() == "dataset" {
        write_json_pretty(
            out,
            &json!({
                "ok": false,
                "error": format!("run: {} is a dataset; use hf-import/pull for dataset files", input.target),
            }),
        );
        return Ok(1);
    }

    // modelDir = --dir || XDG_DATA_HOME|~/.local/share/nostrface/models/<infohash|hf-slug-rev>
    let cache_leaf = if !parsed_owned.info_hash_hex.is_empty() {
        parsed_owned.info_hash_hex.to_lowercase()
    } else if let Some(ref imp) = hf_imp {
        crate::hf_fallback::hf_synthetic_cache_key(imp)
    } else {
        crate::pledge::sanitize_model_folder(&parsed_owned.model_id)
    };
    let model_dir = match input.dir.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => crate::util::user_data_dir(None)
            .join("nostrface")
            .join("models")
            .join(cache_leaf),
    };

    let (plan, kind, install_hints) = plan_runtime(&parsed_owned, &model_dir, input)?;

    // Strict SHA-256 + Git-OID cache gate: tampered files never run.
    let checks = verify_against_event_with_git_oids(&parsed_owned, &hf_git_oids, &model_dir);
    let cached = all_files_verified(&checks);
    let tampered: Vec<Value> = checks
        .iter()
        .filter(|c| c.get("status").and_then(|v| v.as_str()) == Some("tampered"))
        .cloned()
        .collect();
    if !tampered.is_empty() {
        write_json_pretty(
            out,
            &json!({
                "ok": false,
                "verified": false,
                "error": "SHA-256 verification failed on cached weights before load — refusing to execute tampered files",
                "modelId": parsed_owned.model_id,
                "infoHash": parsed_owned.info_hash_hex,
                "modelDir": model_dir.to_string_lossy(),
                "tampered": tampered,
            }),
        );
        return Ok(1);
    }

    if input.dry_run {
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "dryRun": true,
                "modelId": parsed_owned.model_id,
                "infoHash": parsed_owned.info_hash_hex,
                "modelDir": model_dir.to_string_lossy(),
                "cached": cached,
                "verified": cached,
                "formatKind": kind,
                "runtime": plan.as_ref().map(|p| p.runtime.clone()),
                "command": plan.as_ref().map(command_json),
                "endpoint": plan.as_ref().and_then(|p| p.endpoint.clone()),
                "installHints": install_hints,
            }),
        );
        return Ok(0);
    }

    // Pull missing weights via the download engine (run.ts:442-481)
    if !cached {
        std::fs::create_dir_all(&model_dir)
            .map_err(|e| format!("run: mkdir {}: {e}", model_dir.display()))?;
        let mut dl_buf: Vec<u8> = Vec::new();
        let dl_rc = run_download_with_opts(
            &DownloadInput {
                model_id: if is_oap {
                    target_lower.clone()
                } else {
                    parsed_owned.model_id.clone()
                },
                dir: model_dir.to_string_lossy().to_string(),
                relays: input.relays.clone(),
                revision: parsed_owned.revision.clone().or_else(|| input.revision.clone()),
                slice: None,
                slice_target_bytes: None,
                authors: input.authors.clone(),
                p2p: !input.no_p2p,
                no_default_trackers: args
                    .map(|a| crate::args::has_flag(a, "no-default-trackers"))
                    .unwrap_or(false),
                peer_timeout_ms: input.peer_timeout_ms,
                stall_timeout_ms: input.stall_timeout_ms,
                trackers: input.trackers.clone(),
                seed: None,
                engine_options: input.engine_options.clone(),
            },
            DownloadExtraOptions {
                args,
                no_upstream: crate::hf_fallback::is_upstream_disabled(args),
                hf_mirrors: crate::hf_fallback::resolve_hf_mirrors(args),
                publish: args.map(|a| crate::args::has_flag(a, "publish")).unwrap_or(false),
                nsec: args.and_then(|a| crate::args::flag(a, "nsec")),
                on_published: None,
            },
            transport,
            &mut dl_buf,
        )?;
        if dl_rc != 0 {
            let dl_out = String::from_utf8_lossy(&dl_buf).trim().to_string();
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "error": "failed to pull verified weights before load",
                    "modelId": parsed_owned.model_id,
                    "modelDir": model_dir.to_string_lossy(),
                    "downloadOutput": if dl_out.is_empty() { Value::Null } else { json!(dl_out) },
                }),
            );
            return Ok(dl_rc);
        }
        if let Ok(dl_val) = serde_json::from_slice::<Value>(&dl_buf) {
            if let Some(ih) = dl_val.get("infoHash").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                parsed_owned.info_hash_hex = ih.to_string();
            }
        }
        // Re-verify every file on disk after pull before launching (run.ts:483-501)
        let checks = verify_against_event_with_git_oids(&parsed_owned, &hf_git_oids, &model_dir);
        if !all_files_verified(&checks) {
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "verified": false,
                    "error": "SHA-256 verification failed after pull — refusing to load unverified weights",
                    "modelId": parsed_owned.model_id,
                    "modelDir": model_dir.to_string_lossy(),
                    "files": checks,
                }),
            );
            return Ok(1);
        }
    }
    let parsed = &parsed_owned;

    let Some(plan) = plan else {
        write_json_pretty(
            out,
            &json!({
                "ok": false,
                "verified": true,
                "cached": cached,
                "modelId": parsed.model_id,
                "infoHash": parsed.info_hash_hex,
                "modelDir": model_dir.to_string_lossy(),
                "formatKind": kind,
                "error": format!("weights are SHA-256 verified on disk, but no local {kind} runtime was found in PATH"),
                "installHints": install_hints,
            }),
        );
        return Ok(1);
    };

    // ollama: register the verified GGUF via a Modelfile (run.ts:525-547)
    if plan.runtime == "ollama" {
        if let (Some(mf), Some(name)) = (&plan.ollama_modelfile_path, plan.ollama_model_name.clone()) {
            if plan.entrypoint.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                return Err("run: refusing unsafe entrypoint containing control characters for Ollama Modelfile".into());
            }
            let quoted_ep = format!(
                "\"{}\"",
                plan.entrypoint.replace('\\', "\\\\").replace('"', "\\\"")
            );
            std::fs::write(mf, format!("FROM {quoted_ep}\n"))
                .map_err(|e| format!("run: write Modelfile: {e}"))?;
            let create_args = vec![
                "create".to_string(),
                name,
                "-f".to_string(),
                mf.to_string_lossy().to_string(),
            ];
            let rc = spawn_runtime_status(&plan.resolved_bin, &create_args, &model_dir)
                .map_err(|e| format!("run: spawn ollama: {e}"))?
                .code()
                .unwrap_or(130);
            if rc != 0 {
                write_json_pretty(
                    out,
                    &json!({
                        "ok": false,
                        "verified": true,
                        "error": format!("ollama create exited with code {rc}"),
                        "modelId": parsed.model_id,
                        "modelDir": model_dir.to_string_lossy(),
                    }),
                );
                return Ok(rc);
            }
        }
    }

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "verified": true,
            "cached": cached,
            "modelId": parsed.model_id,
            "infoHash": parsed.info_hash_hex,
            "modelDir": model_dir.to_string_lossy(),
            "runtime": plan.runtime,
            "entrypoint": plan.entrypoint,
            "endpoint": plan.endpoint,
            "command": command_json(&plan),
        }),
    );

    // Launch the runtime with inherited stdio and cwd=modelDir (run.ts:549-569);
    // a signal-killed child reports 130 (run.ts:342).
    let status = spawn_runtime_status(&plan.resolved_bin, &plan.args, &model_dir)
        .map_err(|e| format!("run: spawn {}: {e}", plan.bin))?;
    Ok(status.code().unwrap_or(130))
}

#[cfg(test)]
mod safe_join_tests {
    use super::*;

    #[test]
    fn safe_join_blocks_win32_ntfs_and_traversal_hazards() {
        let base = std::env::temp_dir().join("nf-safe-join");
        let rejected = [
            "",
            "C:foo",
            "d:sub/weights.gguf",
            "/foo/bar",
            "foo/bar/",
            "foo//bar",
            "sub\\weights.bin",
            "\\weights.bin",
            "model.gguf:ads",
            "sub/model.gguf:$DATA",
            "NUL.gguf",
            "nul.txt",
            "NUL .gguf",
            "CON",
            "con",
            "PRN.bin",
            "AUX.safetensors",
            "COM1",
            "com9.gguf",
            "LPT1.bin",
            "lpt9",
            "sub/CON.gguf",
            "trailing.",
            "sub/trailing.",
            "trailing ",
            "sub/trailing ",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "bad<name.gguf",
            "bad>name.gguf",
            "bad\"name.gguf",
            "bad|name.gguf",
            "bad?name.gguf",
            "bad*name.gguf",
            "ctrl\x00byte.gguf",
            "ctrl\x1fbyte.gguf",
            "ctrl\nbyte.gguf",
        ];
        for bad in rejected {
            assert!(
                safe_join(&base, bad).is_none(),
                "safe_join must reject {bad:?}"
            );
        }

        // Valid relative POSIX paths (including leading-dot .gitattributes & normal COM10/CONSOLE stems)
        for good in [
            "model.gguf",
            "weights/model-q4_k_m.gguf",
            ".gitattributes",
            "CONSOLE.md",
            "COM10.bin",
            "LPT10.bin",
            "config.v2.json",
        ] {
            assert!(
                safe_join(&base, good).is_some(),
                "safe_join must allow {good:?}"
            );
        }
    }
}
