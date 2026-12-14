//! `nf hf-import` — offline-safe HF metadata import.
//!
//! The dispatch path passes `std::env::var("NF_HF_FIXTURE")` so offline tests
//! can inject a local fixture instead of contacting Hugging Face. The fixture
//! is a JSON object `{"repo": {...}, "tree": [...]}` mirroring the HF repo API
//! and tree API responses; `parse_hf_repo_api` + `parse_hf_tree` +
//! `merge_hf_tree` (nf-core) produce the same `HfImport` the live path does.

use std::io::Write;

use serde_json::{json, Value};

use crate::cli::Res;
use crate::util::write_json_pretty;

pub fn run_hf_import(
    args: &crate::args::ParsedArgs,
    out: &mut dyn Write,
    fixture: Option<&str>,
) -> Res<i32> {
    let model_id = match args.positional.first() {
        Some(m) => m.clone(),
        None => return Err(crate::usage::usage().into()),
    };
    let repo_type = if crate::args::has_flag(args, "dataset") {
        nf_core::hf::HfRepoType::Dataset
    } else {
        nf_core::hf::HfRepoType::Model
    };
    let options = nf_core::hf::HfImportOptions {
        repo_type: Some(repo_type),
        revision: crate::args::flag(args, "revision"),
        timeout_ms: Some(10_000),
        token: std::env::var("HF_TOKEN").ok(),
        endpoint: None,
        skip_tree: false,
        fallback_id: None,
    };

    // Injected fixture path (offline tests): never contacts Hugging Face.
    let meta = match fixture {
        Some(path) => {
            let body = std::fs::read_to_string(path)
                .map_err(|e| format!("hf-import: fixture read {path}: {e}"))?;
            let fx: Value = serde_json::from_str(&body)
                .map_err(|e| format!("hf-import: fixture parse {path}: {e}"))?;
            let repo = fx
                .get("repo")
                .ok_or_else(|| format!("hf-import: fixture {path} has no 'repo' key"))?;
            let mut imp = nf_core::hf::parse_hf_repo_api(repo, &options)?;
            if let Some(tree) = fx.get("tree") {
                let files = nf_core::hf::parse_hf_tree(tree)?;
                imp = nf_core::hf::merge_hf_tree(imp, files);
            }
            imp
        }
        None => {
            // Live path (only reached when fixture is None).
            nf_core::hf::fetch_hf_repo(&model_id, &options).map_err(|e| e.to_string())?
        }
    };

    // HfImport keys — camelCase gitOid/sha256 (publish.ts / hf.ts output)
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

    let mut obj = json!({
        "ok": true,
        "modelId": meta.model_id,
        "title": meta.title,
        "type": meta.repo_type.as_str(),
        "revision": meta.revision,
        "upstream": meta.upstream,
        "webSeed": meta.web_seed,
        "license": meta.license,
        "architecture": meta.architecture,
        "params": meta.params,
        "files": files_json,
        "formats": meta.formats,
        "totalSize": meta.total_size,
        "tags": meta.tags,
        "gated": meta.gated,
        "source": meta.source,
    });
    // TS omits undefined keys; keep the shape stable for tests.
    if let Some(r) = obj.get("revision").and_then(|v| v.as_str()) {
        if r.is_empty() {
            obj.as_object_mut().unwrap().remove("revision");
        }
    }
    if let Some(ws) = obj.get("webSeed").and_then(|v| v.as_str()) {
        if ws.is_empty() {
            obj.as_object_mut().unwrap().remove("webSeed");
        }
    }

    if let Some(out_dir) = crate::args::flag(args, "out") {
        std::fs::create_dir_all(&out_dir)?;
        let path = std::path::Path::new(&out_dir).join("hf-import.json");
        std::fs::write(&path, serde_json::to_string_pretty(&obj).unwrap())?;
    }
    write_json_pretty(out, &obj);
    Ok(0)
}