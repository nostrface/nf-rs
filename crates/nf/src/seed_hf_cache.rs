//! `nf seed-hf-cache` — parity of apps/cli/src/seed-hf-cache.ts.
//!
//! Seeds Hugging Face models that are already in the local cache. For each
//! repository (one active snapshot per repo, preferring refs/main then newest
//! mtime, skipping `.incomplete`/`.lock` files), the indexed kind-2003 event
//! is matched by modelId (and revision); the snapshot is verified against the
//! event's sha256 tags via the same matchTorrent logic as `nf seed`, then a
//! real seeder session is started per swarm on the engine.
//!
//! Statuses per seed-hf-cache.ts:70-89: would-seed | would-publish |
//! seeding | published-and-seeding | unindexed | mismatch | error.
//!
//! Seed policy: the 50ms poll loop below honors the --seed-ratio/--seed-time
//! policy (deadline = start + time_ms; ratio = sum(session.uploaded()) /
//! sum(snapshot sizes)). cli.rs passes `policy: seed_policy(&args, true)?`
//! into SeedHfCacheInput (parity of apps/cli/src/cli.ts:436), so both bounds
//! are live. When the policy carries no time bound, the same NF_SEED_MAX_MS
//! env hook `nf seed` uses caps the loop as a test-only deterministic bound;
//! with neither bound the loop seeds continuously, matching
//! seed-hf-cache.ts:577-581.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use crate::cli::Res;
use crate::engine::{load_engine, P2pFile};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::{write_json_compact, write_json_pretty, EngineOptions, SeedPolicy};

pub struct SeedHfCacheInput {
    pub cache_dir: Option<String>,
    pub model_type: Option<String>,
    pub filter: Option<String>,
    pub limit: Option<u64>,
    pub publish: bool,
    pub nsec: Option<String>,
    pub relays: Vec<String>,
    pub authors: Vec<String>,
    pub dry_run: bool,
    pub trackers: Vec<String>,
    pub no_default_trackers: bool,
    pub engine_options: EngineOptions,
    pub policy: Option<SeedPolicy>,
}

/// Default Hugging Face cache directory (checks `HF_HUB_CACHE` first, then
/// `HF_HOME`, `XDG_CACHE_HOME`, `HOME`/`USERPROFILE`/`HOMEDRIVE`+`HOMEPATH`,
/// `%LOCALAPPDATA%`, and never falls back to relative CWD).
pub fn default_cache_dir() -> String {
    if let Ok(d) = std::env::var("HF_HUB_CACHE") {
        let t = d.trim();
        if !t.is_empty() {
            return PathBuf::from(t).to_string_lossy().to_string();
        }
    }
    if let Ok(d) = std::env::var("HF_HOME") {
        let t = d.trim();
        if !t.is_empty() {
            return PathBuf::from(t).join("hub").to_string_lossy().to_string();
        }
    }
    crate::util::user_cache_dir(None)
        .join("huggingface")
        .join("hub")
        .to_string_lossy()
        .to_string()
}

/// An active snapshot found in the HF cache.
#[derive(Clone)]
struct HfSnapshot {
    model_type: &'static str,
    model_id: String,
    revision: String,
    snapshot_dir: PathBuf,
    files: Vec<(String, u64)>,
    total_size: u64,
}

/// Parse "models--org--model" / "datasets--org--ds" → (type, modelId).
fn parse_hf_cache_folder(name: &str) -> Option<(&'static str, String)> {
    let (typ, rest) = if let Some(rest) = name.strip_prefix("models--") {
        ("model", rest)
    } else if let Some(rest) = name.strip_prefix("datasets--") {
        ("dataset", rest)
    } else {
        return None;
    };
    let mut parts: Vec<&str> = rest.split("--").filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let owner = parts.remove(0);
    let repo = parts.join("--");
    Some((typ, format!("{owner}/{repo}")))
}

/// Recursively list regular files (following symlinks, with loop protection)
/// relative to `root`, normalized to POSIX `'/'` separators and sorted in
/// BEP-52 component-wise raw UTF-8 byte order.
pub fn walk_snapshot_files(root: &Path) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    let mut ancestors: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    if let Ok(canon_root) = std::fs::canonicalize(root) {
        ancestors.insert(canon_root);
    }
    walk_into(root, root, &mut ancestors, &mut out);
    out.sort_by(|a, b| nf_core::hybrid::compare_torrent_paths(&a.0, &b.0));
    out
}

fn walk_into(
    root: &Path,
    dir: &Path,
    ancestors: &mut std::collections::HashSet<PathBuf>,
    out: &mut Vec<(String, u64)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let fname_str = fname.to_string_lossy();
        if matches!(
            fname_str.as_ref(),
            ".git" | ".pad" | ".huggingface" | ".cache" | "__pycache__"
        ) {
            continue;
        }
        let path = ent.path();
        // Follow symlinks so real huggingface_hub `snapshots/<rev>/* -> ../../blobs/<sha>`
        // entries resolve to their target file size on Windows, macOS, and Linux.
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            if let Ok(canon) = std::fs::canonicalize(&path) {
                if !ancestors.insert(canon.clone()) {
                    continue;
                }
                walk_into(root, &path, ancestors, out);
                ancestors.remove(&canon);
            }
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(os) => Some(os.to_string_lossy().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if rel.is_empty() {
                continue;
            }
            // Keep `.incomplete` and `.lock` visible so `scan_hf_cache` detects
            // and skips incomplete snapshots; otherwise exclude OS/editor junk
            // (`.DS_Store`, `desktop.ini`, `thumbs.db`, `.tmp`, `.part`, etc.).
            if !rel.ends_with(".incomplete")
                && !rel.ends_with(".lock")
                && nf_core::oap::should_exclude_oap_path(&rel)
            {
                continue;
            }
            out.push((rel, meta.len()));
        }
    }
}

/// Scan the HF cache for one active snapshot per repo.
fn scan_hf_cache(
    cache_dir: &Path,
    model_type: Option<&str>,
    filter: Option<&str>,
    limit: Option<u64>,
) -> Vec<HfSnapshot> {
    let filter_lower = filter.map(|f| f.trim().to_lowercase());
    let mut results: Vec<HfSnapshot> = Vec::new();
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return results;
    };
    for ent in entries.flatten() {
        let Ok(meta) = std::fs::metadata(ent.path()) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        let Some((typ, model_id)) = parse_hf_cache_folder(&name) else {
            continue;
        };
        if let Some(t) = model_type {
            if t != typ {
                continue;
            }
        }
        if let Some(f) = &filter_lower {
            if !model_id.to_lowercase().contains(f) {
                continue;
            }
        }
        let repo_root = ent.path();
        let preferred_rev = std::fs::read_to_string(repo_root.join("refs").join("main"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Ok(snaps) = std::fs::read_dir(repo_root.join("snapshots")) else {
            continue;
        };
        let mut revs: Vec<(String, PathBuf, SystemTime)> = Vec::new();
        for rev in snaps.flatten() {
            let Ok(m) = std::fs::metadata(rev.path()) else {
                continue;
            };
            if !m.is_dir() {
                continue;
            }
            revs.push((
                rev.file_name().to_string_lossy().to_string(),
                rev.path(),
                m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            ));
        }
        revs.sort_by(|a, b| {
            let pa = preferred_rev.as_deref() == Some(a.0.as_str());
            let pb = preferred_rev.as_deref() == Some(b.0.as_str());
            pb.cmp(&pa).then_with(|| b.2.cmp(&a.2))
        });
        for (rev, dir, _mtime) in revs {
            let files = walk_snapshot_files(&dir);
            if files.is_empty() {
                continue;
            }
            if files
                .iter()
                .any(|(rel, _)| rel.ends_with(".incomplete") || rel.ends_with(".lock"))
            {
                continue;
            }
            let total: u64 = files.iter().map(|(_, s)| s).sum();
            if total == 0 {
                continue;
            }
            results.push(HfSnapshot {
                model_type: typ,
                model_id,
                revision: rev,
                snapshot_dir: dir,
                files,
                total_size: total,
            });
            break;
        }
        if let Some(l) = limit {
            if results.len() as u64 >= l {
                break;
            }
        }
    }
    results.sort_by(|a, b| a.model_id.cmp(&b.model_id));
    results
}

/// Pick the matching event for a snapshot (seed-hf-cache.ts:280-309).
fn pick_matching_event<'a>(
    snap: &HfSnapshot,
    events: &'a [nf_core::nip35::ParsedModelEvent],
) -> Option<&'a nf_core::nip35::ParsedModelEvent> {
    let candidates: Vec<&nf_core::nip35::ParsedModelEvent> = events
        .iter()
        .filter(|e| {
            e.model_id == snap.model_id
                && e.model_type.as_str() == snap.model_type
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    if let Some(exact) = candidates.iter().find(|e| {
        e.revision
            .as_deref()
            .is_some_and(|r| r == snap.revision.as_str())
    }) {
        return Some(exact);
    }
    candidates
        .iter()
        .max_by_key(|e| e.event.created_at)
        .copied()
}

/// Resolve trackers for the publish path (trackers.ts:31-46).
fn resolve_publish_trackers(input: &SeedHfCacheInput) -> Vec<String> {
    nf_core::trackers::resolve_trackers(&nf_core::trackers::ResolveTrackersOptions {
        trackers: input.trackers.clone(),
        no_default_trackers: input.no_default_trackers,
    })
}

pub fn run_seed_hf_cache(
    input: &SeedHfCacheInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let cache_dir = match input.cache_dir.as_deref() {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => default_cache_dir(),
    };

    // --publish without key (and not dry-run) → error (seed-hf-cache.ts:244-246)
    let resolved_publish_key = if input.publish && !input.dry_run {
        let k = crate::key::resolve_nsec(input.nsec.as_deref(), None)
            .map_err(|e| format!("seed-hf-cache: {e}"))?
            .ok_or_else(|| crate::key::missing_key_error("seed-hf-cache: --publish"))?;
        Some(k)
    } else {
        None
    };

    let snapshots = scan_hf_cache(
        &Path::new(&cache_dir),
        input.model_type.as_deref(),
        input.filter.as_deref(),
        input.limit,
    );

    if snapshots.is_empty() {
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "cacheDir": cache_dir,
                "scanned": 0,
                "results": [],
                "message": "no complete Hugging Face snapshots found in cache",
            }),
        );
        return Ok(0);
    }

    // Fetch all kind-2003 events (author-filtered like seed.ts)
    let all = query_model_events(transport, &input.relays, json!({}), 30_000)?;
    let events: Vec<nf_core::nip35::ParsedModelEvent> = if input.authors.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|e| input.authors.iter().any(|a| e.event.pubkey == *a))
            .collect()
    };

    let trackers_for_publish = resolve_publish_trackers(input);
    let mut results: Vec<Value> = Vec::new();
    // (snapshot, infoHash, p2p files, trackers)
    let mut to_seed: Vec<(HfSnapshot, String, Vec<P2pFile>, Vec<String>, Vec<u8>)> = Vec::new();

    for snap in &snapshots {
        let matched = pick_matching_event(snap, &events);
        if let Some(m) = matched {
            if input.dry_run {
                results.push(json!({
                    "modelId": snap.model_id,
                    "type": snap.model_type,
                    "revision": snap.revision,
                    "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                    "totalSize": snap.total_size,
                    "fileCount": snap.files.len(),
                    "status": "would-seed",
                    "infoHash": m.info_hash_hex,
                    "infoHashV2": m.info_hash_v2,
                    "eventId": m.event.id,
                }));
                continue;
            }
            let match_opts = crate::seed::MatchOptions::default();
            match crate::seed::match_torrent(&snap.snapshot_dir, m, &match_opts) {
                Ok((Some(mt), _)) => {
                    let mut trackers: Vec<String> = Vec::new();
                    for t in m.trackers.iter().chain(input.trackers.iter()) {
                        let s = t.trim();
                        if !s.is_empty() && !trackers.iter().any(|x| x == s) {
                            trackers.push(s.to_string());
                        }
                    }
                    let files: Vec<P2pFile> = m
                        .files
                        .iter()
                        .map(|f| P2pFile {
                            name: f.name.clone(),
                            size: f.size,
                            sha256: f.sha256.clone().unwrap_or_default(),
                        })
                        .collect();
                    to_seed.push((snap.clone(), m.info_hash_hex.clone(), files, trackers, mt.torrent));
                    results.push(json!({
                        "modelId": snap.model_id,
                        "type": snap.model_type,
                        "revision": snap.revision,
                        "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                        "totalSize": snap.total_size,
                        "fileCount": snap.files.len(),
                        "status": "seeding",
                        "infoHash": m.info_hash_hex,
                        "infoHashV2": m.info_hash_v2,
                        "eventId": m.event.id,
                    }));
                }
                Ok((None, _)) => {
                    if !input.publish {
                        results.push(json!({
                            "modelId": snap.model_id,
                            "type": snap.model_type,
                            "revision": snap.revision,
                            "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                            "totalSize": snap.total_size,
                            "fileCount": snap.files.len(),
                            "status": "mismatch",
                            "infoHash": m.info_hash_hex,
                            "reason": "local snapshot infohash differs from indexed event (different revision/files); pass --publish to publish this revision",
                        }));
                        continue;
                    }
                    // fall through to publish
                }
                Err(e) => {
                    results.push(json!({
                        "modelId": snap.model_id,
                        "type": snap.model_type,
                        "revision": snap.revision,
                        "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                        "totalSize": snap.total_size,
                        "fileCount": snap.files.len(),
                        "status": "error",
                        "reason": e,
                    }));
                    continue;
                }
            }
        }

        // unindexed or publish
        if !input.publish {
            results.push(json!({
                "modelId": snap.model_id,
                "type": snap.model_type,
                "revision": snap.revision,
                "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                "totalSize": snap.total_size,
                "fileCount": snap.files.len(),
                "status": "unindexed",
                "reason": "not indexed on configured relays; pass --publish --nsec $NF_NSEC to index & seed",
            }));
            continue;
        }
        if input.dry_run {
            results.push(json!({
                "modelId": snap.model_id,
                "type": snap.model_type,
                "revision": snap.revision,
                "snapshotDir": snap.snapshot_dir.to_string_lossy(),
                "totalSize": snap.total_size,
                "fileCount": snap.files.len(),
                "status": "would-publish",
            }));
            continue;
        }

        // publish path (seed-hf-cache.ts:413-477)
        let tail = snap
            .model_id
            .rsplit('/')
            .next()
            .unwrap_or(&snap.model_id)
            .to_string();
        let piece_length = nf_core::hybrid::suggest_piece_length(snap.total_size as usize);
        let srcs: Vec<nf_core::hybrid::HybridFileSource> = snap
            .files
            .iter()
            .map(|(rel, size)| nf_core::hybrid::HybridFileSource {
                path: rel.clone(),
                source: nf_core::hybrid::FileSource::Path(
                    crate::download::safe_join(&snap.snapshot_dir, rel)
                        .unwrap_or_else(|| snap.snapshot_dir.join(rel)),
                ),
                length: Some(*size as usize),
            })
            .collect();
        let built = nf_core::hybrid::create_hybrid_torrent(
            &nf_core::hybrid::HybridTorrentOptions {
                name: tail.clone(),
                files: srcs,
                piece_length,
                trackers: trackers_for_publish.clone(),
                url_list: vec![],
                comment: Some(format!(
                    "NostrFace HF cache publish: {}@{}",
                    snap.model_id, snap.revision
                )),
                created_by: None,
                creation_date: nf_core::hybrid::CreationDate::Now,
                private: false,
                pad_last_file: true,
                sha256: true,
                ..Default::default()
            },
        )?;
        let secret = resolved_publish_key
            .as_ref()
            .ok_or_else(|| crate::key::missing_key_error("seed-hf-cache: --publish"))?
            .secret;
        let is_dataset = snap.model_type == "dataset";
        let prefix = if is_dataset {
            format!("datasets/{}", snap.model_id)
        } else {
            snap.model_id.clone()
        };
        let flat_web_seed = format!("https://huggingface.co/{}/resolve/{}/", prefix, snap.revision);
        let upstream = format!("https://huggingface.co/{prefix}");
        let model_type_enum = if is_dataset {
            nf_core::nip35::ModelType::Dataset
        } else {
            nf_core::nip35::ModelType::Model
        };
        let rel_names: Vec<String> = snap.files.iter().map(|(r, _)| r.clone()).collect();
        let formats = nf_core::nip35::detect_formats(&rel_names, model_type_enum);
        let event = nf_core::nip35::create_model_event(
            &nf_core::nip35::ModelPublishInput {
                title: tail.clone(),
                model_id: snap.model_id.clone(),
                info_hash_hex: built.info_hash_v1.clone(),
                info_hash_v2_hex: Some(built.info_hash_v2.clone()),
                model_type: Some(model_type_enum),
                revision: Some(snap.revision.clone()),
                upstream: Some(upstream),
                license: None,
                architecture: None,
                quantization: None,
                params: None,
                formats,
                total_size: Some(snap.total_size),
                files: built
                    .files
                    .iter()
                    .map(|f| nf_core::nip35::ModelFile {
                        name: f.path.clone(),
                        size: f.length as u64,
                        sha256: f.sha256.clone(),
                        pieces_root: f.pieces_root.clone(),
                    })
                    .collect(),
                trackers: trackers_for_publish.clone(),
                web_seeds: vec![],
                flat_web_seeds: vec![flat_web_seed],
                ipfs_cids: vec![],
                categories: vec![],
                description: None,
                seeders: None,
                leechers: None,
                created_at: None,
            },
            &secret,
        )?;
        transport.publish(&input.relays, 30_000, &event)?;
        let files: Vec<P2pFile> = built
            .files
            .iter()
            .map(|f| P2pFile {
                name: f.path.clone(),
                size: f.length as u64,
                sha256: f.sha256.clone().unwrap_or_default(),
            })
            .collect();
        to_seed.push((
            snap.clone(),
            built.info_hash_v1.clone(),
            files,
            trackers_for_publish.clone(),
            built.torrent.clone(),
        ));
        results.push(json!({
            "modelId": snap.model_id,
            "type": snap.model_type,
            "revision": snap.revision,
            "snapshotDir": snap.snapshot_dir.to_string_lossy(),
            "totalSize": snap.total_size,
            "fileCount": snap.files.len(),
            "status": "published-and-seeding",
            "infoHash": built.info_hash_v1,
            "infoHashV2": built.info_hash_v2,
            "eventId": event.id,
        }));
    }

    if input.dry_run || to_seed.is_empty() {
        write_json_pretty(
            out,
            &json!({
                "ok": true,
                "cacheDir": cache_dir,
                "dryRun": input.dry_run,
                "scanned": snapshots.len(),
                "seedingCount": 0,
                "results": results,
            }),
        );
        return Ok(0);
    }

    let engine = match load_engine(&input.engine_options) {
        Ok(e) => e,
        Err(err) => {
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "cacheDir": cache_dir,
                    "error": format!("torrent engine unavailable: {err}"),
                    "results": results,
                }),
            );
            return Ok(1);
        }
    };

    let mut sessions = Vec::new();
    let base_port = engine.opts.torrent_port.unwrap_or(0);
    for (snap, info_hash, files, trackers, torrent_bytes) in &to_seed {
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|f| {
                crate::download::safe_join(&snap.snapshot_dir, &f.name)
                    .unwrap_or_else(|| snap.snapshot_dir.join(&f.name))
            })
            .collect();
        let handle = if !crate::rqbit_engine::is_loopback_test_mode(
            trackers,
            &input.relays,
            engine.opts.dht,
        ) && !torrent_bytes.is_empty()
        {
            engine.start_seed_rqbit(
                info_hash,
                torrent_bytes.clone(),
                &snap.snapshot_dir,
                trackers.clone(),
            )
        } else {
            let port = base_port.wrapping_add(sessions.len() as u32) as u16;
            let mut h = engine.start_seed_dir(info_hash, files, &paths, port);
            if h.is_err() && port != 0 {
                h = engine.start_seed_dir(info_hash, files, &paths, 0);
            }
            h
        };
        if let Ok(h) = handle {
            sessions.push(h);
        }
    }

    // transports (parity of webtorrent.ts:108-114)
    let mut transports = vec!["tcp".to_string()];
    if engine.opts.dht {
        transports.push("dht".to_string());
    }
    if !to_seed.is_empty() {
        transports.push("trackers".to_string());
    }

    write_json_pretty(
        out,
        &json!({
            "ok": true,
            "cacheDir": cache_dir,
            "scanned": snapshots.len(),
            "seedingCount": sessions.len(),
            "engine": "webtorrent",
            "transports": transports,
            "results": results,
        }),
    );
    if sessions.is_empty() {
        return Ok(0);
    }

    // 50ms poll wait policy (seed-hf-cache.ts:568-600): wait until the policy
    // (timeMs / ratio) is reached, or SIGINT/seedStop; deadline = start +
    // time_ms, ratio = sum(session.uploaded()) / sum(snapshot total sizes).
    // The bounds come from the SeedPolicy cli.rs passes in; when the policy
    // carries no time bound the NF_SEED_MAX_MS env hook caps the loop as a
    // test-only deterministic bound. With neither a ratio nor a time bound the
    // loop seeds continuously until an external stop, matching
    // seed-hf-cache.ts:577-581.
    let started = Instant::now();
    let n_swarm = sessions.len();
    let total_size: u64 = to_seed.iter().map(|(snap, _, _, _, _)| snap.total_size).sum();
    let deadline = match input.policy.as_ref().and_then(|p| p.time_ms) {
        Some(t) => Some(started + Duration::from_millis(t)),
        None => std::env::var("NF_SEED_MAX_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|t| started + Duration::from_millis(t)),
    };
    let ratio: Option<f64> = input.policy.as_ref().and_then(|p| p.ratio);
    loop {
        if let Some(d) = deadline {
            if Instant::now() >= d {
                break;
            }
        }
        if let Some(r) = ratio {
            let uploaded: u64 = sessions.iter().map(|s| s.uploaded()).sum();
            if total_size > 0 && (uploaded as f64) / (total_size as f64) >= r {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut total_uploaded = 0u64;
    for s in sessions.iter() {
        total_uploaded += s.uploaded();
    }
    for s in sessions.iter() {
        s.stop();
    }
    for s in sessions {
        let _ = s.join();
    }
    write_json_compact(
        out,
        &json!({
            "ok": true,
            "seeded": true,
            "swarms": n_swarm,
            "uploaded": total_uploaded,
            "ms": started.elapsed().as_millis() as u64,
        }),
    );
    Ok(0)
}