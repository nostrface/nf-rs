//! `nf verify --event-file ev.json --dir ./downloads` — parity of apps/cli/src/verify.ts.
//! Exit 0 = clean, exit 2 = invalid/unsigned kind-2003 event, exit 1 = tampered/missing > 0.

use std::io::Write;

use serde_json::{json, Value};

use crate::cli::Res;
use crate::util::{write_json_pretty};

pub fn run_verify(event_file: &str, dir: &str, out: &mut dyn Write) -> Res<i32> {
    let raw = std::fs::read_to_string(event_file)
        .map_err(|e| format!("read {event_file}: {e}"))?;
    let value: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("verify: invalid JSON in {event_file}: {e}"))?;
    let event: nf_core::event::Event = match serde_json::from_value(value.clone()) {
        Ok(e) => e,
        Err(_) => {
            write_json_pretty(
                out,
                &json!({"ok": false, "error": format!("invalid or unsigned kind-2003 event: {event_file}")}),
            );
            return Ok(2);
        }
    };
    let parsed = match nf_core::nip35::parse_model_event(&event) {
        Some(p) => p,
        None => {
            write_json_pretty(
                out,
                &json!({"ok": false, "error": format!("invalid or unsigned kind-2003 event: {event_file}")}),
            );
            return Ok(2);
        }
    };
    let root = crate::util::clean_canonicalize(std::path::Path::new(dir))
        .map_err(|e| format!("resolve dir {dir}: {e}"))?;
    for f in &parsed.files {
        if crate::download::safe_join(&root, &f.name).is_none() {
            write_json_pretty(
                out,
                &json!({"ok": false, "error": format!("unsafe file path in event: {}", f.name)}),
            );
            return Ok(2);
        }
    }
    let tags: Vec<nf_core::verify::PublishedFile> = parsed
        .files
        .iter()
        .map(|f| nf_core::verify::PublishedFile {
            name: f.name.clone(),
            sha256: f.sha256.clone(),
        })
        .collect();
    let mut results = nf_core::verify::verify_model_files(&tags, |name| {
        crate::download::safe_join(&root, name)
            .unwrap_or_else(|| root.join("__invalid__"))
            .to_string_lossy()
            .to_string()
    });
    let mut verified = 0u64;
    let mut tampered = 0u64;
    let mut missing = 0u64;
    let mut no_hash = 0u64;
    let mut results_json: Vec<Value> = Vec::new();
    for (r, file) in results.iter_mut().zip(&parsed.files) {
        if r.status == nf_core::verify::VerifyStatus::Verified {
            let size = crate::download::safe_join(&root, &file.name)
                .and_then(|path| std::fs::metadata(path).ok()).map(|meta| meta.len());
            if size != Some(file.size) {
                r.status = nf_core::verify::VerifyStatus::Tampered;
            }
        }
        match r.status {
            nf_core::verify::VerifyStatus::Verified => verified += 1,
            nf_core::verify::VerifyStatus::Tampered => tampered += 1,
            nf_core::verify::VerifyStatus::Missing => missing += 1,
            nf_core::verify::VerifyStatus::NoHashPublished => no_hash += 1,
            _ => {}
        }
        results_json.push(json!({
            "name": r.name,
            "expected": r.expected,
            "actual": r.actual,
            "status": r.status.as_str(),
        }));
    }
    let summary = json!({
        "verified": verified,
        "tampered": tampered,
        "missing": missing,
        "noHashPublished": no_hash,
    });
    // verify.ts:52 — ok: allVerified(results) (non-empty and every file verified)
    let all_ok = nf_core::verify::all_verified(&results);
    write_json_pretty(
        out,
        &json!({
            "ok": all_ok,
            "modelId": parsed.model_id,
            "infoHash": parsed.info_hash_hex,
            "summary": summary,
            "results": results_json,
        }),
    );
    Ok(if all_ok { 0 } else { 1 })
}