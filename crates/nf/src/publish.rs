//! `nf publish` — parity of apps/cli/src/publish.ts (PublishResult keys).
//! Torrent + kind-2003 event construction and publish are offline-safe;
//! relays go through the injected transport.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::bech32::decode_secret_key;
use crate::cli::Res;
use crate::relay::RelayTransport;
use crate::util::write_json_pretty;

pub fn run_publish(
    args: &crate::args::ParsedArgs,
    transport: &dyn RelayTransport,
    out: &mut dyn Write,
) -> Res<i32> {
    let from_hf = crate::args::flag(args, "from-hf");
    // cli.ts:205-235 — HF prefill mode: --from-hf without a local dir.
    // Emits {ok,mode:"hf-prefill",prefill,files,totalSize,next}; the
    // optional prefill keys are omitted when None (JSON.stringify drops
    // undefined keys).
    if let Some(from_hf) = from_hf.clone() {
        if args.positional.is_empty() {
            return run_publish_prefill(args, &from_hf, out);
        }
    }
    let dir = match args.positional.first() {
        Some(d) => d.clone(),
        None => return Err("publish: usage: nf publish <dir> --id org/name".into()),
    };
    let model_id = match crate::args::flag(args, "id") {
        Some(m) => m,
        // cli.ts:264 — modelId defaults to --from-hf when --id is absent
        None => match from_hf.clone() {
            Some(f) => f,
            None => return Err("publish: usage: nf publish <dir> --id org/name".into()),
        },
    };
    let type_flag = match crate::args::flag(args, "type") {
        Some(t) if t == "model" || t == "dataset" => Some(t),
        Some(_) => return Err("publish: --type must be model or dataset".into()),
        None => None,
    };
    let dataset_flag = crate::args::has_flag(args, "dataset");

    let nsec = crate::args::flag(args, "nsec").or_else(crate::util::env_nsec);
    let nsec = match nsec {
        Some(n) => n,
        None => return Err("publish: --nsec nsec1... or NF_NSEC env is required".into()),
    };
    let secret = decode_secret_key(&nsec).map_err(|e| format!("publish: {e}"))?;

    let path = Path::new(&dir);
    if !path.exists() {
        return Err(format!("publish: directory not found: {dir}").into());
    }
    let root = crate::util::clean_canonicalize(path)?;

    // cli.ts:203-207 — upstream metadata for --from-hf; offline-safe via
    // NF_HF_FIXTURE exactly like hf_import.rs:16-62.
    let hf_meta = match from_hf.as_deref() {
        Some(id) => {
            let repo_type = if type_flag.as_deref() == Some("dataset") || dataset_flag {
                nf_core::hf::HfRepoType::Dataset
            } else {
                nf_core::hf::HfRepoType::Model
            };
            Some(fetch_hf_meta(id, repo_type, crate::args::flag(args, "revision"))?)
        }
        None => None,
    };

    // cli.ts:267 — type = typeFlag ?? hf?.type (default "model")
    let is_dataset = type_flag.as_deref() == Some("dataset")
        || dataset_flag
        || hf_meta
            .as_ref()
            .map(|m| m.repo_type == nf_core::hf::HfRepoType::Dataset)
            .unwrap_or(false);

    // collect files recursively in deterministic sorted POSIX relative-path order
    // (following symlinks safely with loop protection; skipping dotfiles/.git/OS junk
    // while preserving `.gitattributes` for Packing Standard v1.1 parity)
    fn walk_publish_dir(
        base: &std::path::Path,
        dir: &std::path::Path,
        ancestors: &mut std::collections::HashSet<std::path::PathBuf>,
        out: &mut Vec<(String, std::path::PathBuf, u64)>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            let fname_lower = fname_str.to_ascii_lowercase();
            if fname_str != ".gitattributes"
                && (fname_str.starts_with('.')
                    || fname_str == "__pycache__"
                    || fname_lower == "desktop.ini"
                    || fname_lower == "thumbs.db")
            {
                continue;
            }
            let p = entry.path();
            let meta = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(_) if entry.file_type().map(|ft| ft.is_symlink()).unwrap_or(false) => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if meta.is_dir() {
                if let Ok(canon) = std::fs::canonicalize(&p) {
                    if !ancestors.insert(canon.clone()) {
                        continue;
                    }
                    walk_publish_dir(base, &p, ancestors, out)?;
                    ancestors.remove(&canon);
                }
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap_or(&p)
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(os) => Some(os.to_string_lossy().to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                if rel.is_empty() || nf_core::oap::should_exclude_oap_path(&rel) {
                    continue;
                }
                out.push((rel, p, meta.len()));
            }
        }
        Ok(())
    }

    let mut discovered: Vec<(String, std::path::PathBuf, u64)> = Vec::new();
    let mut ancestors: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();
    if let Ok(canon_root) = std::fs::canonicalize(&root) {
        ancestors.insert(canon_root);
    }
    walk_publish_dir(&root, &root, &mut ancestors, &mut discovered)?;
    discovered.sort_by(|a, b| nf_core::hybrid::compare_torrent_paths(&a.0, &b.0));

    let mut files: Vec<nf_core::hybrid::HybridFileSource> = Vec::new();
    let mut total_size = 0u64;
    let mut local_files: Vec<(String, u64)> = Vec::new();
    for (rel_name, p, len) in discovered {
        total_size += len;
        local_files.push((rel_name.clone(), len));
        files.push(nf_core::hybrid::HybridFileSource {
            path: rel_name,
            source: nf_core::hybrid::FileSource::Path(p),
            length: None,
        });
    }
    if files.is_empty() {
        return Err(format!("publish: no files in {dir}").into());
    }

    // cli.ts:260-262 — upstreamFiles: name -> {sha256, gitOid, size}
    let upstream_files: Vec<(String, Option<String>, Option<String>, Option<u64>)> =
        hf_meta.as_ref().map(|m| {
            m.files
                .iter()
                .map(|f| (f.name.clone(), f.sha256.clone(), f.git_oid.clone(), f.size))
                .collect()
        }).unwrap_or_default();

    // publish.ts:165-181 — cheap upstream checks BEFORE the torrent:
    // membership warnings + size-mismatch error.
    let mut warnings: Vec<String> = Vec::new();
    if hf_meta.is_some() {
        for (rel, len) in &local_files {
            match upstream_files.iter().find(|(n, _, _, _)| n == rel) {
                None => {
                    warnings.push(format!(
                        "{rel}: not in upstream revision (flat web seed cannot serve it)"
                    ));
                }
                Some((_, _, _, Some(usize))) if *usize != *len => {
                    return Err(format!(
                        "publish: {rel} is {len} bytes but upstream revision has {usize} \
                         — local files don't match the pinned revision"
                    )
                    .into());
                }
                _ => {}
            }
        }
        for (uname, _, _, _) in &upstream_files {
            if !local_files.iter().any(|(n, _)| n == uname) {
                warnings.push(format!("{uname}: in upstream revision but missing locally"));
            }
        }
    }

    let piece_length = crate::args::flag(args, "piece-length")
        .and_then(|p| p.parse::<usize>().ok())
        .unwrap_or(16384);

    let mut trackers: Vec<String> = crate::args::flag_all(args, "tracker");
    if !crate::args::has_flag(args, "no-default-trackers") {
        trackers.extend(
            nf_core::trackers::DEFAULT_TRACKERS
                .iter()
                .map(|s| s.to_string()),
        );
    }

    // cli.ts:256-258 — BEP-19 web seeds + flat web seeds (hf webSeed
    // appended unless --no-hf-webseed)
    let web_seeds = crate::args::flag_all(args, "webseed");
    let mut flat_web_seeds = crate::args::flag_all(args, "flat-webseed");
    if let Some(ws) = hf_meta.as_ref().and_then(|m| m.web_seed.as_ref()) {
        if !crate::args::has_flag(args, "no-hf-webseed") {
            flat_web_seeds.push(ws.clone());
        }
    }

    // publish.ts: name = path.basename(root); sanitize drive-root fallback (e.g. `C:\`)
    // so `model_id` ("org/name") never passes `/` or `:` into create_hybrid_torrent.
    let name = derive_publish_torrent_name(&root, &model_id);

    let options = nf_core::hybrid::HybridTorrentOptions {
        name: name.clone(),
        files,
        piece_length,
        trackers,
        url_list: web_seeds.clone(),
        comment: crate::args::flag(args, "comment"),
        created_by: None,
        creation_date: nf_core::hybrid::CreationDate::Now,
        private: crate::args::has_flag(args, "private"),
        pad_last_file: true,
        sha256: true,
        ..Default::default()
    };
    let torrent = nf_core::hybrid::create_hybrid_torrent(&options)
        .map_err(|e| format!("publish: {e}"))?;

    // cli.ts:281-282 — revision/upstream default from hf metadata
    let revision = crate::args::flag(args, "revision")
        .or_else(|| hf_meta.as_ref().and_then(|m| m.revision.clone()));
    let upstream = crate::args::flag(args, "upstream")
        .or_else(|| hf_meta.as_ref().map(|m| m.upstream.clone()));

    // publish.ts:183-207 — local-bytes-vs-upstream-hash pinning AFTER the
    // torrent: sha256 hex compare (case-insensitive) or git blob oid
    // (sha1("blob <size>\0" + bytes)); mismatch => exit 1.
    if hf_meta.is_some() {
        let mut mismatched: Vec<String> = Vec::new();
        for f in &torrent.files {
            if let Some((_, sha, oid, _)) =
                upstream_files.iter().find(|(n, _, _, _)| *n == f.path)
            {
                if let Some(u) = sha {
                    if let Some(local) = &f.sha256 {
                        if u.to_lowercase() != local.to_lowercase() {
                            mismatched.push(f.path.clone());
                        }
                    }
                } else if let Some(u) = oid {
                    let oid = git_blob_oid(&root.join(&f.path), f.length as u64)?;
                    if oid != u.to_lowercase() {
                        mismatched.push(f.path.clone());
                    }
                }
            }
        }
        if !mismatched.is_empty() {
            let rev_suffix = match &revision {
                Some(r) => format!(" {r}"),
                None => String::new(),
            };
            return Err(format!(
                "publish: local bytes differ from upstream revision{rev_suffix} for: {}",
                mismatched.join(", ")
            )
            .into());
        }
    }

    // write the .torrent next to the data (outDir = --out ?? root)
    let out_dir = crate::args::flag(args, "out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.clone());
    std::fs::create_dir_all(&out_dir)?;
    let torrent_path = out_dir.join(format!("{name}.torrent"));
    std::fs::write(&torrent_path, &torrent.torrent)?;

    let model_type = if is_dataset {
        nf_core::nip35::ModelType::Dataset
    } else {
        nf_core::nip35::ModelType::Model
    };

    let input_formats = crate::args::flag_all(args, "format");
    let formats = if !input_formats.is_empty() {
        input_formats
    } else {
        nf_core::nip35::detect_formats(&local_files.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), model_type)
    };

    // cli.ts:265-270 — meta flags default from hf metadata; flag names
    // --title/--license/--arch/--quant/--params per the reference.
    let title = crate::args::flag(args, "title")
        .or_else(|| hf_meta.as_ref().map(|m| m.title.clone()))
        .unwrap_or_else(|| name.clone());
    let license = crate::args::flag(args, "license")
        .or_else(|| hf_meta.as_ref().and_then(|m| m.license.clone()));
    let architecture = crate::args::flag(args, "arch")
        .or_else(|| hf_meta.as_ref().and_then(|m| m.architecture.clone()));
    let quantization = crate::args::flag(args, "quant");
    let params = crate::args::flag(args, "params")
        .or_else(|| hf_meta.as_ref().and_then(|m| m.params.clone()));

    let input = nf_core::nip35::ModelPublishInput {
        title,
        model_id: model_id.clone(),
        info_hash_hex: torrent.info_hash_v1.clone(),
        info_hash_v2_hex: Some(torrent.info_hash_v2.clone()),
        model_type: Some(model_type),
        revision: revision.clone(),
        upstream: upstream.clone(),
        formats: formats.clone(),
        total_size: Some(total_size),
        trackers: options.trackers.clone(),
        license,
        architecture,
        quantization,
        params,
        files: torrent
            .files
            .iter()
            .map(|f| nf_core::nip35::ModelFile {
                name: f.path.clone(),
                size: f.length as u64,
                sha256: f.sha256.clone(),
                pieces_root: f.pieces_root.clone(),
            })
            .collect(),
        web_seeds: web_seeds.clone(),
        flat_web_seeds,
        ipfs_cids: crate::args::flag_all(args, "ipfs"),
        categories: crate::args::flag_all(args, "category"),
        description: crate::args::flag(args, "description"),
        seeders: crate::args::flag(args, "seeders").and_then(|s| s.parse::<i64>().ok()),
        leechers: crate::args::flag(args, "leechers").and_then(|s| s.parse::<i64>().ok()),
        created_at: None,
    };
    let event = nf_core::nip35::create_model_event(&input, &secret)
        .map_err(|e| format!("publish: {e}"))?;
    let relays = crate::args::relay_list(args);
    let relays = if !relays.is_empty() { relays } else { crate::util::env_relays() };
    // publish.ts:265-271 — with no relays configured the reference emits
    // {skipped:true} and skips transport.publish entirely.
    let publish = if relays.is_empty() {
        None
    } else {
        Some(transport.publish(&relays, 30_000, &event)?)
    };

    // PublishResult keys — publish.ts output shape
    let files_json: Vec<Value> = torrent
        .files
        .iter()
        .map(|f| {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), json!(f.path));
            m.insert("size".into(), json!(f.length));
            if let Some(s) = &f.sha256 {
                m.insert("sha256".into(), json!(s));
            }
            if let Some(p) = &f.pieces_root {
                m.insert("piecesRoot".into(), json!(p));
            }
            Value::Object(m)
        })
        .collect();

    let mut result = json!({
        "ok": true,
        "modelId": model_id,
        "type": model_type.as_str(),
        "name": name,
        "infoHash": torrent.info_hash_v1,
        "infoHashV2": torrent.info_hash_v2,
        "magnet": torrent.magnet,
        "torrentPath": torrent_path.to_string_lossy(),
        "pieceLength": torrent.piece_length,
        "trackers": options.trackers.clone(),
        "formats": formats,
        "totalSize": torrent.total_length,
        "files": files_json,
        "warnings": warnings,
        "event": serde_json::to_value(&event).unwrap_or(Value::Null),
        "publish": match &publish {
            None => json!({ "skipped": true }),
            Some(p) => json!({
                "accepted": p.accepted,
                "acceptedBy": p.accepted_by,
                "rejectedBy": p.rejected_by,
            }),
        },
    });
    if let Some(r) = &revision {
        result.as_object_mut().unwrap().insert("revision".into(), json!(r));
    }
    if let Some(u) = &upstream {
        result.as_object_mut().unwrap().insert("upstream".into(), json!(u));
    }
    write_json_pretty(out, &result);
    Ok(0)
}

/// cli.ts:203-207 — fetch upstream HF metadata for --from-hf. Offline-safe:
/// `NF_HF_FIXTURE` injects a local fixture exactly like hf_import.rs:16-62;
/// otherwise the live `fetch_hf_repo` path is used.
fn fetch_hf_meta(
    from_hf: &str,
    repo_type: nf_core::hf::HfRepoType,
    revision: Option<String>,
) -> Res<nf_core::hf::HfImport> {
    let options = nf_core::hf::HfImportOptions {
        repo_type: Some(repo_type),
        revision,
        timeout_ms: Some(10_000),
        token: std::env::var("HF_TOKEN").ok(),
        endpoint: None,
        skip_tree: false,
        fallback_id: None,
    };

    // Injected fixture path (offline tests): never contacts Hugging Face.
    match std::env::var("NF_HF_FIXTURE").ok() {
        Some(path) => {
            let body = std::fs::read_to_string(&path)
                .map_err(|e| format!("publish: fixture read {path}: {e}"))?;
            let fx: Value = serde_json::from_str(&body)
                .map_err(|e| format!("publish: fixture parse {path}: {e}"))?;
            let repo = fx
                .get("repo")
                .ok_or_else(|| format!("publish: fixture {path} has no 'repo' key"))?;
            let mut imp = nf_core::hf::parse_hf_repo_api(repo, &options)?;
            if let Some(tree) = fx.get("tree") {
                let files = nf_core::hf::parse_hf_tree(tree)?;
                imp = nf_core::hf::merge_hf_tree(imp, files);
            }
            Ok(imp)
        }
        None => {
            // Live path (only reached when fixture is None).
            Ok(nf_core::hf::fetch_hf_repo(from_hf, &options).map_err(|e| e.to_string())?)
        }
    }
}

/// git blob oid: sha1("blob <size>\0" + content), streamed
/// (publish.ts:133-138 gitBlobOid).
fn git_blob_oid(path: &Path, size: u64) -> Res<String> {
    use sha1::{Digest, Sha1};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha1::new();
    h.update(format!("blob {size}\0"));
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// apps/cli/src/cli.ts:205-235 — HF prefill mode (`--from-hf` with no local
/// dir). Offline-safe: `NF_HF_FIXTURE` injects a local fixture exactly like
/// hf_import.rs:16-62; otherwise the the live `fetch_hf_repo` path is used.
///
/// Emit (exit 0): {ok:true, mode:"hf-prefill", prefill:{modelId,title,type,
/// revision,upstream,webSeed,license,architecture,params,formats}, files,
/// totalSize, next}. Optional prefill keys (revision/webSeed/license/
/// architecture/params) are OMITTED when None (JSON.stringify drops
/// undefined). With --out, <out>/hf-prefill.json is written as 2-space
/// pretty JSON with NO trailing newline and no mkdir; stdout gets the same
/// object pretty + "\n". Error paths stay {ok:false,error} exit 1.
fn run_publish_prefill(
    args: &crate::args::ParsedArgs,
    from_hf: &str,
    out: &mut dyn Write,
) -> Res<i32> {
    // cli.ts:198-201 — type validation before the fetch
    if let Some(t) = crate::args::flag(args, "type") {
        if t != "model" && t != "dataset" {
            return Err("publish: --type must be model or dataset".into());
        }
    }
    let repo_type = if crate::args::flag(args, "type").as_deref() == Some("dataset")
        || crate::args::has_flag(args, "dataset")
    {
        nf_core::hf::HfRepoType::Dataset
    } else {
        nf_core::hf::HfRepoType::Model
    };
    let meta = fetch_hf_meta(from_hf, repo_type, crate::args::flag(args, "revision"))?;

    // HfImport/HfFile are NOT Serialize — hand-build {name,size,sha256?,
    // gitOid?} mirroring hf_import.rs:64-79.
    let files_json: Vec<Value> = meta
        .files
        .iter()
        .map(|f| {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), json!(f.name));
            m.insert("size".into(), json!(f.size));
            if let Some(s) = &f.sha256 {
                m.insert("sha256".into(), json!(s));
            }
            if let Some(g) = &f.git_oid {
                m.insert("gitOid".into(), json!(g));
            }
            Value::Object(m)
        })
        .collect();

    let mut prefill = serde_json::Map::new();
    prefill.insert("modelId".into(), json!(from_hf));
    prefill.insert("title".into(), json!(meta.title));
    prefill.insert("type".into(), json!(meta.repo_type.as_str()));
    if let Some(r) = &meta.revision {
        prefill.insert("revision".into(), json!(r));
    }
    prefill.insert("upstream".into(), json!(meta.upstream));
    if let Some(ws) = &meta.web_seed {
        prefill.insert("webSeed".into(), json!(ws));
    }
    if let Some(l) = &meta.license {
        prefill.insert("license".into(), json!(l));
    }
    if let Some(a) = &meta.architecture {
        prefill.insert("architecture".into(), json!(a));
    }
    if let Some(p) = &meta.params {
        prefill.insert("params".into(), json!(p));
    }
    prefill.insert("formats".into(), json!(meta.formats));

    // cli.ts:228-231 — keep the reference's literal "ow publish" (byte
    // parity); revision falls back to "main"; --dataset when the fetched
    // type is dataset.
    let rev_display = meta.revision.as_deref().unwrap_or("main");
    let dataset_suffix = if meta.repo_type == nf_core::hf::HfRepoType::Dataset {
        " --dataset"
    } else {
        ""
    };
    let next = format!(
        "download the repo files (at revision {rev_display}) into a directory, \
then re-run: ow publish <dir> --id {from_hf} --from-hf {from_hf}{dataset_suffix} [meta flags] --nsec ..."
    );

    let result = json!({
        "ok": true,
        "mode": "hf-prefill",
        "prefill": Value::Object(prefill),
        "files": files_json,
        "totalSize": meta.total_size,
        "next": next,
    });

    // cli.ts:232-235 — 2-space pretty, no trailing newline, no mkdir.
    if let Some(out_dir) = crate::args::flag(args, "out") {
        let path = std::path::Path::new(&out_dir).join("hf-prefill.json");
        std::fs::write(&path, serde_json::to_string_pretty(&result).unwrap())?;
    }
    write_json_pretty(out, &result);
    Ok(0)
}

pub fn derive_publish_torrent_name(root: &Path, model_id: &str) -> String {
    let valid = |s: &str| -> bool {
        !s.is_empty()
            && s != "."
            && s != ".."
            && !s.contains('/')
            && !s.contains('\\')
            && !s.contains(':')
    };
    root.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| valid(s))
        .unwrap_or_else(|| {
            model_id
                .rsplit('/')
                .next()
                .filter(|s| valid(s))
                .map(|s| s.to_string())
                .unwrap_or_else(|| crate::pledge::sanitize_model_folder(model_id))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_publish_torrent_name_sanitizes_drive_root_fallback() {
        assert_eq!(
            derive_publish_torrent_name(Path::new("/"), "Qwen/Qwen2.5-7B-GGUF"),
            "Qwen2.5-7B-GGUF"
        );
        assert_eq!(
            derive_publish_torrent_name(Path::new("/models/qwen-local"), "Qwen/Qwen2.5-7B-GGUF"),
            "qwen-local"
        );
        assert_eq!(
            derive_publish_torrent_name(Path::new("/"), "org/bad:name"),
            "org_bad_name"
        );
    }
}