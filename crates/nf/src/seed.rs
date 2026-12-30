//! `nf seed` — parity of apps/cli/src/seed.ts.
//!
//! Seeds already-downloaded files. The metainfo comes from (in order):
//!   1. `--torrent`, or any top-level `*.torrent` in `<dir>`, accepted only
//!      if its v1 infohash (sha1 of the info dict) equals the event's `x`;
//!   2. a rebuild of the BEP-52 hybrid torrent from the event's file list,
//!      trying the `--piece-length` value (or the size-based schedules
//!      `openFacePieceLength` / `suggestPieceLength`) and the name candidates
//!      of seed.ts:73-96.
//! Local files are checked against the event's sha256 tags (trust boundary):
//! nothing tampered is ever seeded. Seeding runs on the real engine via
//! `Engine::start_seed_dir` with the 50ms poll wait policy.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::cli::Res;
use crate::engine::{load_engine, P2pFile};
use crate::relay::{query_model_events, RelayTransport};
use crate::util::{write_json_compact, write_json_pretty, SeedPolicy};

pub struct SeedInput {
    pub dir: String,
    pub model_id: String,
    pub relays: Vec<String>,
    pub revision: Option<String>,
    pub authors: Vec<String>,
    pub torrent_path: Option<String>,
    pub name: Option<String>,
    pub piece_length: Option<u32>,
    pub trackers: Vec<String>,
    pub policy: Option<SeedPolicy>,
    pub engine_options: crate::util::EngineOptions,
}

/// A matched metainfo plus how it was matched (seed.ts:53-59).
pub struct MatchedTorrent {
    pub torrent: Vec<u8>,
    pub matched_by: &'static str,
    pub name: Option<String>,
    pub piece_length: Option<u32>,
    pub source: Option<String>,
}

/// matchTorrent options (seed.ts:112-207).
#[derive(Default)]
pub struct MatchOptions {
    pub torrent_path: Option<String>,
    pub name: Option<String>,
    pub piece_length: Option<u32>,
}

/// OpenFace deterministic BEP-52 piece-length schedule (seed.ts:62-70).
fn open_face_piece_length(total_bytes: u64) -> usize {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if total_bytes < 64 * MIB {
        256 * 1024
    } else if total_bytes < 512 * MIB {
        MIB as usize
    } else if total_bytes < 4 * GIB {
        (4 * MIB) as usize
    } else if total_bytes < 32 * GIB {
        (8 * MIB) as usize
    } else {
        (16 * MIB) as usize
    }
}

/// Name candidates for a rebuild (deduped, order = likelihood), seed.ts:73-96.
pub fn name_candidates(dir: &Path, p: &nf_core::nip35::ParsedModelEvent, explicit: Option<&str>) -> Vec<String> {
    if let Some(e) = explicit {
        return vec![e.to_string()];
    }
    let tail = p.model_id.rsplit('/').next().unwrap_or(&p.model_id).to_string();
    let dbl = p.model_id.replace('/', "--");
    let rev_names: Vec<String> = match &p.revision {
        Some(rev) => vec![
            format!("{dbl}@{}", &rev[..rev.len().min(12)]),
            format!("{dbl}@{}", &rev[..rev.len().min(8)]),
            format!("{dbl}@{}", &rev[..rev.len().min(7)]),
            format!("{dbl}@{rev}"),
        ],
        None => vec![],
    };
    let base_name = crate::util::clean_canonicalize(dir)
        .ok()
        .and_then(|c| c.file_name().map(|n| n.to_string_lossy().to_string()));
    let mut raw: Vec<String> = rev_names;
    if let Some(b) = base_name {
        raw.push(b);
    }
    raw.push(tail);
    if !p.title.is_empty() {
        raw.push(p.title.clone());
    }
    raw.push(p.model_id.replace('/', "-"));
    raw.push(dbl);
    raw.push(p.model_id.replace('/', "_"));
    raw.push(p.model_id.clone());
    let mut out: Vec<String> = Vec::new();
    for s in raw {
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.contains('/')
            || s.contains('\\')
            || s.contains(':')
        {
            continue;
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// sha1 of the info dict of a bencoded .torrent (v1 infohash), if parseable.
fn torrent_file_v1_infohash(bytes: &[u8]) -> Option<String> {
    let (decoded, spans) = nf_core::bencode::bdecode_spans(bytes).ok()?;
    if decoded.get("info").is_none() {
        return None;
    }
    let (_, (start, end)) = spans.iter().find(|(k, _)| k == "info")?;
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(&bytes[*start..*end]);
    Some(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

struct RebuildFile {
    rel: String,
    abs: PathBuf,
    len: u64,
}

fn assemble_from_hashed(
    hashed: &nf_core::hybrid::HashedHybridFiles,
    name: &str,
    pad_last: bool,
    pad_style: nf_core::hybrid::PadStyle,
    force_multi_file: bool,
) -> Result<nf_core::hybrid::HybridTorrent, String> {
    nf_core::hybrid::assemble_hybrid_torrent(
        hashed,
        name,
        pad_last,
        pad_style,
        force_multi_file,
        &[],
        &[],
        None,
        None,
        nf_core::hybrid::CreationDate::Omit,
        false,
    )
}

/// Find metainfo whose v1 infohash equals the event's `x` (seed.ts:112-207).
/// Errs on sha256 mismatch against the event (tampered local data).
pub fn match_torrent(
    dir: &Path,
    p: &nf_core::nip35::ParsedModelEvent,
    opts: &MatchOptions,
) -> Result<(Option<MatchedTorrent>, Vec<String>), String> {
    let want = p.info_hash_hex.to_lowercase();
    let mut tried: Vec<String> = Vec::new();

    // 1. torrent files: explicit --torrent or any top-level *.torrent in dir
    let candidates: Vec<String> = match &opts.torrent_path {
        Some(path) => vec![path.clone()],
        None => std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().to_string();
                        if e.path().is_file() && name.ends_with(".torrent") {
                            Some(e.path().to_string_lossy().to_string())
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };
    for path in &candidates {
        match std::fs::read(path) {
            Ok(bytes) => {
                if let Some(v1) = torrent_file_v1_infohash(&bytes) {
                    let base = Path::new(path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.clone());
                    tried.push(format!("torrent-file {base} → {v1}"));
                    if v1 == want {
                        return Ok((
                            Some(MatchedTorrent {
                                torrent: bytes,
                                matched_by: "torrent-file",
                                name: None,
                                piece_length: None,
                                source: Some(path.clone()),
                            }),
                            tried,
                        ));
                    }
                }
            }
            Err(e) => {
                if opts.torrent_path.is_some() {
                    return Err(format!("seed: cannot read --torrent {path}: {e}"));
                }
            }
        }
    }

    // 2. rebuild from the event's file list
    let mut files: Vec<RebuildFile> = Vec::new();
    for f in &p.files {
        let abs = crate::download::safe_join(dir, &f.name)
            .ok_or_else(|| format!("seed: unsafe path in event: {}", f.name))?;
        files.push(RebuildFile {
            rel: f.name.clone(),
            abs,
            len: f.size,
        });
    }
    if files.is_empty() {
        return Err("seed: event lists no files".into());
    }
    let total: u64 = files.iter().map(|f| f.len).sum();
    let is_pirateface = p
        .trackers
        .iter()
        .any(|t| t.to_ascii_lowercase().contains("pirateface"))
        || p.categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case("pirateface"));
    let is_openface = !is_pirateface
        && (p.categories
            .iter()
            .any(|c| c.to_lowercase() == "openface")
            || (p.info_hash_v2.is_some() && p.revision.is_some()));

    let mut attempts: Vec<(usize, bool)> = Vec::new();
    let mut seen: Vec<(usize, bool)> = Vec::new();
    let add_attempt = |piece_length: usize, pad_last: bool, attempts: &mut Vec<(usize, bool)>, seen: &mut Vec<(usize, bool)>| {
        if !seen.contains(&(piece_length, pad_last)) {
            seen.push((piece_length, pad_last));
            attempts.push((piece_length, pad_last));
        }
    };
    if let Some(pl) = opts.piece_length {
        add_attempt(pl as usize, !is_openface, &mut attempts, &mut seen);
        add_attempt(pl as usize, is_openface, &mut attempts, &mut seen);
    } else if is_pirateface {
        add_attempt(nf_core::hybrid::pirate_face_piece_length(total), files.len() > 1, &mut attempts, &mut seen);
        add_attempt(nf_core::hybrid::suggest_piece_length(total as usize), true, &mut attempts, &mut seen);
        add_attempt(open_face_piece_length(total), false, &mut attempts, &mut seen);
    } else if is_openface {
        add_attempt(open_face_piece_length(total), false, &mut attempts, &mut seen);
        add_attempt(nf_core::hybrid::pirate_face_piece_length(total), files.len() > 1, &mut attempts, &mut seen);
        add_attempt(nf_core::hybrid::suggest_piece_length(total as usize), true, &mut attempts, &mut seen);
        add_attempt(open_face_piece_length(total), true, &mut attempts, &mut seen);
        add_attempt(nf_core::hybrid::suggest_piece_length(total as usize), false, &mut attempts, &mut seen);
    } else {
        add_attempt(nf_core::hybrid::suggest_piece_length(total as usize), true, &mut attempts, &mut seen);
        add_attempt(nf_core::hybrid::pirate_face_piece_length(total), files.len() > 1, &mut attempts, &mut seen);
        add_attempt(open_face_piece_length(total), false, &mut attempts, &mut seen);
    }
    let names = name_candidates(dir, p, opts.name.as_deref());
    if names.is_empty() {
        return Err("seed: no name candidates".into());
    }

    let mut hashed_cache: HashMap<usize, nf_core::hybrid::HashedHybridFiles> = HashMap::new();
    let mut sha256_verified = false;

    for (piece_length, pad_last) in attempts {
        // Hash every file from disk ONCE per unique piece_length (1 MiB streaming buffer),
        // computing SHA-256 on the very first pass for the trust check.
        if !hashed_cache.contains_key(&piece_length) {
            let srcs: Vec<nf_core::hybrid::HybridFileSource> = files
                .iter()
                .map(|f| nf_core::hybrid::HybridFileSource {
                    path: f.rel.clone(),
                    source: nf_core::hybrid::FileSource::Path(f.abs.clone()),
                    length: Some(f.len as usize),
                })
                .collect();
            let hashed = nf_core::hybrid::hash_hybrid_files(&srcs, piece_length, !sha256_verified)?;
            if !sha256_verified {
                let mut bad: Vec<String> = Vec::new();
                for bf in &hashed.entries {
                    let ev = p.files.iter().find(|f| f.name == bf.path);
                    if let (Some(_ev), Some(ev_sha), Some(bf_sha)) = (
                        ev,
                        ev.and_then(|e| e.sha256.as_ref()),
                        bf.sha256.as_ref(),
                    ) {
                        if ev_sha.to_lowercase() != bf_sha.to_lowercase() {
                            bad.push(bf.path.clone());
                        }
                    }
                }
                if !bad.is_empty() {
                    return Err(format!(
                        "seed: local files differ from the event's sha256: {} — refusing to seed",
                        bad.join(", ")
                    ));
                }
                sha256_verified = true;
            }
            hashed_cache.insert(piece_length, hashed);
        }
        let hashed = &hashed_cache[&piece_length];
        let probe = assemble_from_hashed(
            hashed,
            &names[0],
            pad_last,
            nf_core::hybrid::PadStyle::Bare,
            false,
        )?;
        let single = probe.single_file;
        if !single {
            let mut pad_styles = vec![("bare", nf_core::hybrid::PadStyle::Bare)];
            if pad_last && files.len() > 1 {
                if is_pirateface {
                    pad_styles.insert(0, ("indexed", nf_core::hybrid::PadStyle::Indexed));
                } else {
                    pad_styles.push(("indexed", nf_core::hybrid::PadStyle::Indexed));
                }
            }
            for (style_label, style) in pad_styles {
                for name in &names {
                    let built = assemble_from_hashed(hashed, name, pad_last, style, false)?;
                    tried.push(format!(
                        "rebuild name=\"{name}\" pieceLength={piece_length} padLast={pad_last} padStyle={style_label} → {}",
                        built.info_hash_v1
                    ));
                    if built.info_hash_v1 == want {
                        return Ok((
                            Some(MatchedTorrent {
                                torrent: built.torrent,
                                matched_by: "rebuild",
                                name: Some(name.clone()),
                                piece_length: Some(piece_length as u32),
                                source: None,
                            }),
                            tried,
                        ));
                    }
                }
            }
        } else {
            tried.push(format!(
                "rebuild single-file \"{}\" pieceLength={piece_length} → {}",
                probe.name, probe.info_hash_v1
            ));
            if probe.info_hash_v1 == want {
                return Ok((
                    Some(MatchedTorrent {
                        torrent: probe.torrent,
                        matched_by: "rebuild",
                        name: Some(probe.name.clone()),
                        piece_length: Some(piece_length as u32),
                        source: None,
                    }),
                    tried,
                ));
            }
        }
        // Single-file edge cases: libtorrent single-file OR PirateFace 1-file multi-file (no pad)
        if files.len() == 1 {
            if !single {
                let built = assemble_from_hashed(
                    hashed,
                    &files[0].rel,
                    pad_last,
                    nf_core::hybrid::PadStyle::Bare,
                    false,
                )?;
                tried.push(format!(
                    "rebuild single-file \"{}\" pieceLength={piece_length} → {}",
                    files[0].rel, built.info_hash_v1
                ));
                if built.info_hash_v1 == want {
                    return Ok((
                        Some(MatchedTorrent {
                            torrent: built.torrent,
                            matched_by: "rebuild",
                            name: Some(files[0].rel.clone()),
                            piece_length: Some(piece_length as u32),
                            source: None,
                        }),
                        tried,
                    ));
                }
            }
            if single || pad_last {
                for name in &names {
                    let built = assemble_from_hashed(
                        hashed,
                        name,
                        false,
                        nf_core::hybrid::PadStyle::Bare,
                        true,
                    )?;
                    tried.push(format!(
                        "rebuild multi-1file \"{name}\" pieceLength={piece_length} → {}",
                        built.info_hash_v1
                    ));
                    if built.info_hash_v1 == want {
                        return Ok((
                            Some(MatchedTorrent {
                                torrent: built.torrent,
                                matched_by: "rebuild",
                                name: Some(name.clone()),
                                piece_length: Some(piece_length as u32),
                                source: None,
                            }),
                            tried,
                        ));
                    }
                }
            }
        }
    }
    Ok((None, tried))
}

/// Count the bad files carried by match_torrent's sha256-mismatch error
/// ("seed: local files differ from the event's sha256: a, b — refusing to
/// seed"), used to fill the reference's `<n>` piece count.
fn sha256_mismatch_bad_count(err: &str) -> usize {
    err.split_once("sha256: ")
        .map(|(_, rest)| rest.split(" — refusing").next().unwrap_or(rest))
        .map(|files| files.split(',').filter(|s| !s.trim().is_empty()).count())
        .unwrap_or(0)
}

pub fn run_seed(
    input: &SeedInput,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    run_seed_with_args(input, None, transport, out)
}

/// Select the best matching `kind:2003` event for `nf seed`, enforcing
/// `--author` / `NF_TRUSTED_AUTHORS` allowlists (fail-closed if any author was
/// requested) and preferring `OFFICIAL_NOSTRFACE_PUBKEY` when no explicit
/// allowlist is supplied (matching `download.rs` and `hf_proxy.rs`).
pub fn select_seed_event(
    events: Vec<nf_core::nip35::ParsedModelEvent>,
    lookup_id: &str,
    by_oap: bool,
    revision: Option<&str>,
    authors: &[String],
) -> Option<nf_core::nip35::ParsedModelEvent> {
    let target_lower = lookup_id.trim().to_ascii_lowercase();
    let enforce_authors = !authors.is_empty();
    let author_set: std::collections::HashSet<String> = authors
        .iter()
        .map(|a| crate::cross_seed::normalize_author_key(a))
        .filter(|a| !a.is_empty())
        .collect();

    let mut best: Option<nf_core::nip35::ParsedModelEvent> = None;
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
        } else if ev.model_id != lookup_id {
            continue;
        }
        if enforce_authors && !author_set.contains(&ev.event.pubkey.to_ascii_lowercase()) {
            continue;
        }
        if let Some(rev) = revision {
            if ev.revision.as_deref() != Some(rev) {
                continue;
            }
        }
        let replace = match best.as_ref() {
            None => true,
            Some(b) => {
                if !enforce_authors {
                    let ev_trusted = ev
                        .event
                        .pubkey
                        .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
                    let b_trusted = b
                        .event
                        .pubkey
                        .eq_ignore_ascii_case(crate::download::OFFICIAL_NOSTRFACE_PUBKEY);
                    if ev_trusted != b_trusted {
                        ev_trusted
                    } else {
                        ev.event.created_at > b.event.created_at
                    }
                } else {
                    ev.event.created_at > b.event.created_at
                }
            }
        };
        if replace {
            best = Some(ev);
        }
    }
    best
}

pub fn run_seed_with_args(
    input: &SeedInput,
    args: Option<&crate::args::ParsedArgs>,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let raw_lower = input.model_id.trim().to_ascii_lowercase();
    let by_oap = nf_core::oap::is_valid_oap_content_id(&raw_lower);
    let (clean_id, repo_type, _) = crate::hf_fallback::normalize_hf_target(&input.model_id, args);
    let lookup_id = if !by_oap && !clean_id.is_empty() {
        clean_id
    } else {
        input.model_id.clone()
    };
    let target_lower = lookup_id.trim().to_ascii_lowercase();
    let want_publish = args.map(|a| crate::args::has_flag(a, "publish")).unwrap_or(false);

    let events_res = if by_oap {
        match query_model_events(transport, &input.relays, json!({"#i": [&target_lower]}), 30_000) {
            Ok(direct) => {
                if !direct
                    .iter()
                    .any(|e| e.oap_content_id.as_deref() == Some(target_lower.as_str()))
                {
                    query_model_events(transport, &input.relays, json!({"limit": 1000}), 30_000)
                } else {
                    Ok(direct)
                }
            }
            Err(e) => Err(e),
        }
    } else {
        query_model_events(transport, &input.relays, json!({"#d": [&lookup_id]}), 30_000)
    };

    let events = match events_res {
        Ok(evs) => evs,
        Err(e) if !want_publish => return Err(e.into()),
        Err(_) => Vec::new(),
    };

    let best = select_seed_event(
        events,
        &lookup_id,
        by_oap,
        input.revision.as_deref(),
        &input.authors,
    );

    let parsed_owned = match best {
        Some(ev) => ev,
        None if want_publish => {
            let abs_dir = crate::util::clean_canonicalize(&input.dir)
                .map_err(|e| format!("seed: cannot resolve {}: {e}", input.dir))?;
            let hf_imp = if crate::hf_fallback::can_use_upstream(args, Some(transport)) {
                crate::hf_fallback::fetch_hf_upstream_repo(
                    &input.model_id,
                    input.revision.as_deref(),
                    false,
                    args,
                )
                .ok()
            } else {
                None
            }
            .unwrap_or_else(|| nf_core::hf::HfImport {
                model_id: lookup_id.clone(),
                title: lookup_id.clone(),
                repo_type,
                revision: input.revision.clone(),
                upstream: String::new(),
                web_seed: None,
                license: None,
                architecture: None,
                params: None,
                files: Vec::new(),
                formats: Vec::new(),
                total_size: 0,
                tags: Vec::new(),
                gated: false,
                source: "local".into(),
            });
            let no_default_trackers = args
                .map(|a| crate::args::has_flag(a, "no-default-trackers"))
                .unwrap_or(false);
            let explicit_nsec = args.and_then(|a| crate::args::flag(a, "nsec"));
            let sk = crate::hf_fallback::resolve_auto_archive_secret_key_with_args(
                explicit_nsec.as_deref(),
                args,
                "seed: --publish",
            )?;
            let resolved_nsec = crate::bech32::encode_nsec(&sk);
            let (_, _, ev_opt, _) = crate::hf_fallback::pack_and_optionally_publish_hf_dir(
                &abs_dir,
                &hf_imp,
                &input.relays,
                &input.trackers,
                no_default_trackers,
                true,
                Some(&resolved_nsec),
                transport,
            )?;
            let ev = ev_opt.ok_or_else(|| "seed: failed to sign kind-2003 event".to_string())?;
            nf_core::nip35::parse_model_event(&ev)
                .ok_or_else(|| "seed: published event failed kind-2003 validation".to_string())?
        }
        None => {
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "error": format!("no kind-2003 event found for {}", lookup_id),
                }),
            );
            return Ok(1);
        }
    };
    let parsed = &parsed_owned;

    // v1 infohash gate (seed.ts:218-221)
    let ih = &parsed.info_hash_hex;
    if ih.len() != 40 || !ih.chars().all(|c| c.is_ascii_hexdigit()) {
        write_json_pretty(
            out,
            &json!({
                "ok": false,
                "error": "event has no v1 infohash (x); cannot seed with the v1 engine",
            }),
        );
        return Ok(1);
    }

    let dir = crate::util::clean_canonicalize(&input.dir)
        .map_err(|e| format!("seed: cannot resolve {}: {e}", input.dir))?;
    let opts = MatchOptions {
        torrent_path: input.torrent_path.clone(),
        name: input.name.clone(),
        piece_length: input.piece_length,
    };
    // seed.ts:253-259 — when local data is missing/corrupt the reference
    // refuses to seed with {ok:false, error:"<n> piece(s) missing or corrupt
    // in <dir>; refusing to seed partial data", infoHash} and exit 1, instead
    // of a bare Err that loses the infoHash key.
    let (matched, tried) = match match_torrent(&dir, parsed, &opts) {
        Ok(v) => v,
        Err(e) if e.starts_with("seed: local files differ from the event's sha256") => {
            let n = sha256_mismatch_bad_count(&e);
            write_json_compact(
                out,
                &json!({
                    "ok": false,
                    "error": format!(
                        "{n} piece(s) missing or corrupt in {}; refusing to seed partial data",
                        dir.display()
                    ),
                    "infoHash": parsed.info_hash_hex,
                }),
            );
            return Ok(1);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(m) = matched else {
        write_json_pretty(
            out,
            &json!({
                "ok": false,
                "error": "no metainfo matches the event infohash; pass --torrent <file>, --name <torrent name> or --piece-length <n>",
                "infoHash": parsed.info_hash_hex,
                "tried": tried,
            }),
        );
        return Ok(1);
    };

    let engine = match load_engine(&input.engine_options) {
        Ok(e) => e,
        Err(err) => {
            write_json_pretty(
                out,
                &json!({
                    "ok": false,
                    "error": format!("torrent engine unavailable: {err}"),
                }),
            );
            return Ok(1);
        }
    };

    // trackers: dedupe(event t tags + --tracker) (seed.ts:249)
    let mut trackers: Vec<String> = Vec::new();
    for t in parsed.trackers.iter().chain(input.trackers.iter()) {
        let s = t.trim();
        if !s.is_empty() && !trackers.iter().any(|x| x == s) {
            trackers.push(s.to_string());
        }
    }

    let files: Vec<P2pFile> = parsed
        .files
        .iter()
        .map(|f| P2pFile {
            name: f.name.clone(),
            size: f.size,
            sha256: f.sha256.clone().unwrap_or_default(),
        })
        .collect();
    let paths: Vec<PathBuf> = parsed
        .files
        .iter()
        .map(|f| {
            crate::download::safe_join(&dir, &f.name)
                .ok_or_else(|| format!("seed: unsafe path in event: {}", f.name))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let port = engine.opts.torrent_port.unwrap_or(0) as u16;
    let handle = if crate::rqbit_engine::is_loopback_test_mode(
        &trackers,
        &input.relays,
        engine.opts.dht,
    ) {
        engine.start_seed_dir(&parsed.info_hash_hex.to_lowercase(), &files, &paths, port)?
    } else {
        engine.start_seed_rqbit(
            &parsed.info_hash_hex.to_lowercase(),
            m.torrent.clone(),
            &dir,
            trackers.clone(),
        )?
    };

    // transports: parity of webtorrent.ts:108-114
    let mut transports = vec!["tcp".to_string()];
    if engine.opts.dht {
        transports.push("dht".to_string());
    }
    if !trackers.is_empty() {
        transports.push("trackers".to_string());
    }

    let mut seeding = json!({
        "ok": true,
        "seeding": true,
        "modelId": input.model_id,
        "infoHash": parsed.info_hash_hex,
        "infoHashV2": parsed.info_hash_v2,
        "matchedBy": m.matched_by,
        "engine": "webtorrent",
        "transports": transports,
        "trackers": trackers,
    });
    if let Some(name) = &m.name {
        seeding["name"] = json!(name);
    }
    if let Some(pl) = m.piece_length {
        seeding["pieceLength"] = json!(pl);
    }
    if let Some(src) = &m.source {
        seeding["torrentFile"] = json!(src);
    }
    write_json_pretty(out, &seeding);

    // 50ms poll wait policy (deadline now+time_ms, ratio=uploaded/total).
    // download.ts:395 — with no --seed-ratio / --seed-time the session seeds
    // continuously until an external stop (SIGINT); the NF_SEED_MAX_MS env
    // hook gives the offline suite a deterministic bound without a signal.
    let total: u64 = parsed.files.iter().map(|f| f.size).sum();
    let started = Instant::now();
    let deadline_ms = input
        .policy
        .as_ref()
        .and_then(|p| p.time_ms)
        .or_else(|| {
            std::env::var("NF_SEED_MAX_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
        });
    let deadline = deadline_ms.map(|t| started + Duration::from_millis(t));
    let ratio = input.policy.as_ref().and_then(|p| p.ratio);
    loop {
        if let Some(d) = deadline {
            if Instant::now() >= d {
                break;
            }
        }
        if let Some(r) = ratio {
            if total > 0 && (handle.uploaded() as f64) / (total as f64) >= r {
                break;
            }
        }
        // no --seed-ratio / --seed-time / NF_SEED_MAX_MS: keep seeding
        // continuously until stop (download.ts:395 "{} = until stop/SIGINT").
        std::thread::sleep(Duration::from_millis(50));
    }
    handle.stop();
    let stats = handle.join()?;
    // Final seeded line (seed.ts:284 + download.ts:396-402):
    // {ok,seeded,infoHash,reason,uploaded,ratio,seededMs}.
    let policy = input.policy.clone().unwrap_or_default();
    write_json_compact(
        out,
        &json!({
            "ok": true,
            "seeded": true,
            "infoHash": parsed.info_hash_hex,
            "reason": crate::download::seed_stop_reason(&policy, stats.ratio),
            "uploaded": stats.uploaded,
            "ratio": stats.ratio,
            "seededMs": started.elapsed().as_millis() as u64,
        }),
    );
    Ok(0)
}