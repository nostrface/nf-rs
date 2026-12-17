//! Open Archive Protocol (OAP v0.5) tree content identity (`oap:tree:sha256:<hex>`)
//! and `oap.nostr@1.0` dual-emission event builders (`Kind 3420` & `Kind 33420`).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::event::{finalize_event, pubkey_from_secret, Event, EventTemplate};
use crate::nip35::{now_secs, ModelFile, ParsedModelFile};

pub const OAP_VERSION: &str = "0.5";
/// Regular NIP-01 append-only kind (1000..9999) so standard relays never overwrite manifests per pubkey.
pub const OAP_MANIFEST_EVENT_KIND: u32 = 3420;
/// Legacy OAP v0.5 catalog kind retained for backward-compatible relay acceptance.
pub const OAP_LEGACY_MANIFEST_EVENT_KIND: u32 = 13420;
pub const OAP_LOCATION_EVENT_KIND: u32 = 33420;

const LEAF_DOMAIN_PREFIX: &[u8] = b"OAP-TREE-LEAF-v0.5\x00";
const NODE_DOMAIN_PREFIX: &[u8] = b"OAP-TREE-NODE-v0.5\x00";

const EXCLUDED_DIR_NAMES: &[&str] = &[
    ".git",
    ".pad",
    ".huggingface",
    ".cache",
    "__pycache__",
];

const EXCLUDED_EXACT_FILES: &[&str] = &[
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    ".env",
];

const EXCLUDED_FILE_SUFFIXES: &[&str] = &[
    ".lock",
    ".tmp",
    ".part",
    ".partial",
    ".aria2",
    ".crdownload",
];

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reports whether `id` is a syntactically valid OAP v0.5 content identifier.
pub fn is_valid_oap_content_id(id: &str) -> bool {
    let Some(rest) = id
        .strip_prefix("oap:tree:")
        .or_else(|| id.strip_prefix("oap:blob:"))
    else {
        return false;
    };
    let Some(hex_part) = rest
        .strip_prefix("blake3:")
        .or_else(|| rest.strip_prefix("sha256:"))
        .or_else(|| rest.strip_prefix("sha3-256:"))
    else {
        return false;
    };
    is_lower_hex_64(hex_part)
}

/// Checks whether a relative POSIX path is excluded under OAP Core v0.5 §4.4 /
/// Canonical Packing Standard v1.1. Note that `.gitattributes` is preserved.
pub fn should_exclude_oap_path(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if EXCLUDED_DIR_NAMES.contains(seg) {
            return true;
        }
    }
    let base = parts.last().copied().unwrap_or("");
    if base == ".gitattributes" {
        return false;
    }
    if EXCLUDED_DIR_NAMES.contains(&base) || EXCLUDED_EXACT_FILES.contains(&base) {
        return true;
    }
    if base.starts_with(".env.") {
        return true;
    }
    EXCLUDED_FILE_SUFFIXES.iter().any(|sfx| base.ends_with(sfx))
}

/// Validates OAP Core v0.5 §4.4 relative POSIX UTF-8 path invariants with zero
/// Unicode normalization.
pub fn is_valid_oap_relative_path(rel_path: &str) -> bool {
    if rel_path.is_empty() {
        return false;
    }
    if rel_path.as_bytes().contains(&0) || rel_path.contains('\\') {
        return false;
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') {
        return false;
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Compares two relative `/` paths component by component using raw unsigned
/// UTF-8 byte order (`"a/b"` sorts BEFORE `"a.txt"`).
pub fn compare_oap_paths_component_wise(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let mut cur_a = a;
    let mut cur_b = b;
    loop {
        let (seg_a, rest_a) = match cur_a.find('/') {
            Some(idx) => (&cur_a[..idx], &cur_a[idx + 1..]),
            None => (cur_a, ""),
        };
        let (seg_b, rest_b) = match cur_b.find('/') {
            Some(idx) => (&cur_b[..idx], &cur_b[idx + 1..]),
            None => (cur_b, ""),
        };
        match seg_a.as_bytes().cmp(seg_b.as_bytes()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (rest_a.is_empty(), rest_b.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {
                cur_a = rest_a;
                cur_b = rest_b;
            }
        }
    }
}

struct NormalizedEntry<'a> {
    path: &'a str,
    size: u64,
    digest: [u8; 32],
}

fn compute_oap_tree_from_entries(mut entries: Vec<NormalizedEntry<'_>>) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    entries.sort_by(|a, b| compare_oap_paths_component_wise(a.path, b.path));
    for w in entries.windows(2) {
        if w[0].path == w[1].path {
            return None;
        }
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let size_ascii = e.size.to_string();
            let mut h = Sha256::new();
            h.update(LEAF_DOMAIN_PREFIX);
            h.update(e.path.as_bytes());
            h.update([0u8]);
            h.update(size_ascii.as_bytes());
            h.update([0u8]);
            h.update(e.digest);
            let sum = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&sum);
            out
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut h = Sha256::new();
                h.update(NODE_DOMAIN_PREFIX);
                h.update(level[i]);
                h.update(level[i + 1]);
                let sum = h.finalize();
                let mut parent = [0u8; 32];
                parent.copy_from_slice(&sum);
                next.push(parent);
            } else {
                // Odd trailing node promoted unchanged without duplication.
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }

    Some(format!("oap:tree:sha256:{}", hex::encode(level[0])))
}

/// Computes the deterministic OAP v0.5 `oap:tree:sha256:<64-lowercase-hex>`
/// binary Merkle root over `ModelFile` entries.
///
/// Returns `None` if zero eligible files remain after Canonical Packing v1.1
/// exclusion filtering, if any eligible file lacks a 64-hex `sha256`, or if any
/// path is invalid or duplicated.
pub fn compute_oap_tree_sha256(files: &[ModelFile]) -> Option<String> {
    let mut entries = Vec::with_capacity(files.len());
    for f in files {
        if !is_valid_oap_relative_path(&f.name) {
            return None;
        }
        if should_exclude_oap_path(&f.name) {
            continue;
        }
        let sha = f.sha256.as_deref()?.to_ascii_lowercase();
        if !is_lower_hex_64(&sha) {
            return None;
        }
        let raw = hex::decode(&sha).ok()?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw);
        entries.push(NormalizedEntry {
            path: &f.name,
            size: f.size,
            digest,
        });
    }
    compute_oap_tree_from_entries(entries)
}

/// Computes the OAP v0.5 SHA-256 tree ID over `ParsedModelFile` entries.
pub fn compute_oap_tree_sha256_parsed(files: &[ParsedModelFile]) -> Option<String> {
    let mut entries = Vec::with_capacity(files.len());
    for f in files {
        if !is_valid_oap_relative_path(&f.name) {
            return None;
        }
        if should_exclude_oap_path(&f.name) {
            continue;
        }
        let sha = f.sha256.as_deref()?.to_ascii_lowercase();
        if !is_lower_hex_64(&sha) {
            return None;
        }
        let raw = hex::decode(&sha).ok()?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw);
        entries.push(NormalizedEntry {
            path: &f.name,
            size: f.size,
            digest,
        });
    }
    compute_oap_tree_from_entries(entries)
}

// ---------------------------------------------------------------------------
// OAP Discovery Profile `oap.nostr@1.0`: Kind 13420 & Kind 33420 Builders
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OapManifestEventInput {
    pub content_id: String,
    pub logical_item_id: String,
    pub publisher_id: Option<String>,
    /// `"manifest"` (default), `"keyset"`, or `"event"`.
    pub record_type: Option<String>,
    /// `"inline"` (default) or `"ref"`.
    pub mode: Option<String>,
    /// 64-char hex raw object digest; defaults to SHA-256 of `payload_json`.
    pub object_id_hex: Option<String>,
    pub payload_json: String,
    pub slices: Vec<String>,
    /// Domain hashtag (`"ai-models"` default).
    pub domain_tag: Option<String>,
    pub created_at: Option<i64>,
}

/// Builds and signs an OAP `oap.nostr@1.0` `Kind 13420` catalog event.
pub fn create_oap_manifest_event(
    input: &OapManifestEventInput,
    secret_key: &[u8; 32],
) -> Result<Event, String> {
    if !is_valid_oap_content_id(&input.content_id) {
        return Err(format!(
            "create_oap_manifest_event: invalid content_id \"{}\"",
            input.content_id
        ));
    }
    if input.logical_item_id.trim().is_empty() {
        return Err("create_oap_manifest_event: logical_item_id is required".into());
    }
    let record_type = input.record_type.as_deref().unwrap_or("manifest");
    let mode = input.mode.as_deref().unwrap_or("inline");
    let object_hex = match &input.object_id_hex {
        Some(h) => h.to_ascii_lowercase(),
        None => hex::encode(Sha256::digest(input.payload_json.as_bytes())),
    };
    if !is_lower_hex_64(&object_hex) {
        return Err(format!(
            "create_oap_manifest_event: invalid object_id_hex \"{}\"",
            object_hex
        ));
    }
    let pub_id = input
        .publisher_id
        .clone()
        .unwrap_or_else(|| format!("nostr:pubkey:{}", pubkey_from_secret(secret_key)));

    let mut tags: Vec<Vec<String>> = vec![
        vec!["oap".into(), OAP_VERSION.into()],
        vec!["t_oap".into(), record_type.into()],
        vec!["m".into(), mode.into()],
        vec!["x".into(), object_hex],
        vec!["c_oap".into(), input.content_id.clone()],
        vec!["i_oap".into(), input.logical_item_id.clone()],
        vec!["p_oap".into(), pub_id],
    ];
    for s in &input.slices {
        if !s.is_empty() {
            tags.push(vec!["s_oap".into(), s.clone()]);
        }
    }
    let domain_tag = input.domain_tag.as_deref().unwrap_or("ai-models");
    if !domain_tag.is_empty() {
        tags.push(vec!["t".into(), domain_tag.into()]);
    }

    let template = EventTemplate {
        kind: OAP_MANIFEST_EVENT_KIND,
        created_at: input.created_at.unwrap_or_else(now_secs),
        tags,
        content: input.payload_json.clone(),
    };
    Ok(finalize_event(&template, secret_key))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OapLocationEndpoint {
    pub protocol: String,
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct OapLocationEventInput {
    pub content_id: String,
    pub announcer_id: Option<String>,
    pub endpoints: Vec<OapLocationEndpoint>,
    pub slices: Vec<String>,
    pub announced_at: Option<i64>,
    pub expires_at: Option<i64>,
}

/// Builds and signs an OAP `oap.nostr@1.0` `Kind 33420` addressable location
/// heartbeat (`d` = `<content_id>:<announcer_id>`).
pub fn create_oap_location_event(
    input: &OapLocationEventInput,
    secret_key: &[u8; 32],
) -> Result<Event, String> {
    if !is_valid_oap_content_id(&input.content_id) {
        return Err(format!(
            "create_oap_location_event: invalid content_id \"{}\"",
            input.content_id
        ));
    }
    if input.endpoints.is_empty() {
        return Err("create_oap_location_event: at least one endpoint is required".into());
    }
    let announcer_id = input
        .announcer_id
        .clone()
        .unwrap_or_else(|| format!("nostr:pubkey:{}", pubkey_from_secret(secret_key)));
    let announced_at = input.announced_at.unwrap_or_else(now_secs);
    let expires_at = input.expires_at.unwrap_or(announced_at + 7 * 86_400);

    let mut tags: Vec<Vec<String>> = vec![
        vec!["d".into(), format!("{}:{}", input.content_id, announcer_id)],
        vec!["oap".into(), OAP_VERSION.into()],
        vec!["c_oap".into(), input.content_id.clone()],
        vec!["p_oap".into(), announcer_id.clone()],
    ];
    for s in &input.slices {
        if !s.is_empty() {
            tags.push(vec!["s_oap".into(), s.clone()]);
        }
    }
    tags.push(vec!["expiration".into(), expires_at.to_string()]);

    let mut payload = serde_json::Map::new();
    payload.insert("announced_at".into(), serde_json::json!(announced_at));
    payload.insert("announcer_id".into(), serde_json::json!(announcer_id));
    payload.insert("content_id".into(), serde_json::json!(input.content_id));
    payload.insert("endpoints".into(), serde_json::json!(input.endpoints));
    payload.insert("expires_at".into(), serde_json::json!(expires_at));
    payload.insert("oap_version".into(), serde_json::json!(OAP_VERSION));
    if !input.slices.is_empty() {
        payload.insert("slices".into(), serde_json::json!(input.slices));
    }
    payload.insert("type".into(), serde_json::json!("location"));

    let content = serde_json::to_string(&serde_json::Value::Object(payload))
        .map_err(|e| e.to_string())?;

    let template = EventTemplate {
        kind: OAP_LOCATION_EVENT_KIND,
        created_at: announced_at,
        tags,
        content,
    };
    Ok(finalize_event(&template, secret_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::verify_event;
    use crate::nip35::{
        create_model_event, create_model_event_with_oap_id, parse_model_event, ModelPublishInput,
        MODEL_EVENT_KIND,
    };

    const GOLDEN_2_LEAF_OAP_ID: &str =
        "oap:tree:sha256:af27def061b9446adbaf37af63fd72649c1fa5d07f0281c66899efd315445f6b";
    const GOLDEN_3_LEAF_OAP_ID: &str =
        "oap:tree:sha256:730937e768d2918b7cd3f372cffecf1573597c2878599704b34711d280f7febf";

    fn golden_2_leaf_files() -> Vec<ModelFile> {
        vec![
            ModelFile {
                name: "a.txt".into(),
                size: 5,
                sha256: Some(
                    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
                ),
                pieces_root: None,
            },
            ModelFile {
                name: "a/b".into(),
                size: 16385,
                sha256: Some(
                    "39061532d423f2d385027b9d40fc07e2bedf7bf3151e8f8bdd5ff005cd5136d1".into(),
                ),
                pieces_root: None,
            },
        ]
    }

    fn golden_3_leaf_files() -> Vec<ModelFile> {
        vec![
            ModelFile {
                name: "a.txt".into(),
                size: 9,
                sha256: Some(
                    "b3c3d22f7378b7f5de4f0be46a4f3b0e9c6f268c717937f89250dbe8b477033c".into(),
                ),
                pieces_root: None,
            },
            ModelFile {
                name: ".gitattributes".into(),
                size: 50,
                sha256: Some(
                    "ee05350c7fda0af4da116020dd7b976d731de3beed4f5e717d5bcc95ead24550".into(),
                ),
                pieces_root: None,
            },
            ModelFile {
                name: "a/b".into(),
                size: 22,
                sha256: Some(
                    "54594381c6a76ff45d5aeb03792fe3c7b0507d6495797e739aaa68f6665fd902".into(),
                ),
                pieces_root: None,
            },
        ]
    }

    #[test]
    fn oap_tree_sha256_matches_golden_conformance_vectors() {
        assert_eq!(
            compare_oap_paths_component_wise("a/b", "a.txt"),
            Ordering::Less
        );
        assert_eq!(
            compute_oap_tree_sha256(&golden_2_leaf_files()).as_deref(),
            Some(GOLDEN_2_LEAF_OAP_ID)
        );
        assert_eq!(
            compute_oap_tree_sha256(&golden_3_leaf_files()).as_deref(),
            Some(GOLDEN_3_LEAF_OAP_ID)
        );

        let mut with_junk = golden_2_leaf_files();
        with_junk.push(ModelFile {
            name: ".pad/1-245759".into(),
            size: 245759,
            sha256: None,
            pieces_root: None,
        });
        with_junk.push(ModelFile {
            name: ".DS_Store".into(),
            size: 6148,
            sha256: None,
            pieces_root: None,
        });
        assert_eq!(
            compute_oap_tree_sha256(&with_junk).as_deref(),
            Some(GOLDEN_2_LEAF_OAP_ID)
        );

        let mut incomplete = golden_2_leaf_files();
        incomplete.push(ModelFile {
            name: "README.md".into(),
            size: 128,
            sha256: None,
            pieces_root: None,
        });
        assert!(compute_oap_tree_sha256(&incomplete).is_none());
    }

    #[test]
    fn kind2003_emits_and_synthesizes_oap_content_id_plus_dual_emission() {
        let sk = [3u8; 32];
        let ev = create_model_event(
            &ModelPublishInput {
                title: "unsloth/Qwen4-35B-A3B-GGUF".into(),
                model_id: "unsloth/Qwen4-35B-A3B-GGUF".into(),
                info_hash_hex: "74315edc8eadb7c1473b4d10134190175f932a36".into(),
                info_hash_v2_hex: Some(
                    "d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815".into(),
                ),
                files: golden_2_leaf_files(),
                created_at: Some(1_735_689_600),
                ..Default::default()
            },
            &sk,
        )
        .unwrap();

        assert!(ev.tags.iter().any(|t| t == &vec!["i".to_string(), GOLDEN_2_LEAF_OAP_ID.to_string()]));
        let parsed = parse_model_event(&ev).unwrap();
        assert_eq!(parsed.oap_content_id.as_deref(), Some(GOLDEN_2_LEAF_OAP_ID));

        // Legacy kind:2003 without explicit ["i", "oap:..."] derives oap_content_id automatically
        let legacy = finalize_event(
            &EventTemplate {
                kind: MODEL_EVENT_KIND,
                created_at: 1_735_689_600,
                tags: vec![
                    vec!["title".into(), "Legacy".into()],
                    vec!["d".into(), "org/legacy".into()],
                    vec!["x".into(), "74315edc8eadb7c1473b4d10134190175f932a36".into()],
                    vec!["file".into(), "a.txt".into(), "5".into()],
                    vec![
                        "sha256".into(),
                        "a.txt".into(),
                        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
                    ],
                    vec!["file".into(), "a/b".into(), "16385".into()],
                    vec![
                        "sha256".into(),
                        "a/b".into(),
                        "39061532d423f2d385027b9d40fc07e2bedf7bf3151e8f8bdd5ff005cd5136d1".into(),
                    ],
                ],
                content: String::new(),
            },
            &sk,
        );
        let parsed_legacy = parse_model_event(&legacy).unwrap();
        assert_eq!(
            parsed_legacy.oap_content_id.as_deref(),
            Some(GOLDEN_2_LEAF_OAP_ID)
        );

        // Compacted >440 KiB event with explicit OAP content ID override preserves full-tree ID
        let compacted = create_model_event_with_oap_id(
            &ModelPublishInput {
                title: "org/compacted-dataset".into(),
                model_id: "org/compacted-dataset".into(),
                info_hash_hex: "74315edc8eadb7c1473b4d10134190175f932a36".into(),
                total_size: Some(16_390),
                files: vec![golden_2_leaf_files().into_iter().next().unwrap()],
                created_at: Some(1_735_689_600),
                ..Default::default()
            },
            Some(Some(GOLDEN_2_LEAF_OAP_ID)),
            &sk,
        )
        .unwrap();
        assert_eq!(
            parse_model_event(&compacted).unwrap().oap_content_id.as_deref(),
            Some(GOLDEN_2_LEAF_OAP_ID)
        );

        // Legacy truncated kind:2003 event (declared size > inline files sum) leaves oap_content_id None
        let truncated_legacy = finalize_event(
            &EventTemplate {
                kind: MODEL_EVENT_KIND,
                created_at: 1_735_689_600,
                tags: vec![
                    vec!["title".into(), "Truncated".into()],
                    vec!["d".into(), "org/truncated".into()],
                    vec!["x".into(), "74315edc8eadb7c1473b4d10134190175f932a36".into()],
                    vec!["size".into(), "16390".into()],
                    vec!["file".into(), "a.txt".into(), "5".into()],
                    vec![
                        "sha256".into(),
                        "a.txt".into(),
                        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
                    ],
                ],
                content: String::new(),
            },
            &sk,
        );
        assert!(parse_model_event(&truncated_legacy).unwrap().oap_content_id.is_none());

        assert_eq!(OAP_MANIFEST_EVENT_KIND, 3420);
        assert_eq!(OAP_LEGACY_MANIFEST_EVENT_KIND, 13420);
        let pub_id = format!("oap-pub:blake3:{}", "11".repeat(32));
        let manifest_ev = create_oap_manifest_event(
            &OapManifestEventInput {
                content_id: GOLDEN_2_LEAF_OAP_ID.into(),
                logical_item_id: "oap-item:ai:unsloth/Qwen4-35B-A3B-GGUF".into(),
                publisher_id: Some(pub_id.clone()),
                record_type: None,
                mode: None,
                object_id_hex: None,
                payload_json: format!(
                    "{{\"content_id\":\"{GOLDEN_2_LEAF_OAP_ID}\",\"oap_version\":\"0.5\",\"type\":\"manifest\"}}"
                ),
                slices: vec!["s00".into()],
                domain_tag: None,
                created_at: Some(1_735_689_600),
            },
            &sk,
        )
        .unwrap();
        assert_eq!(manifest_ev.kind, 3420);
        assert!(verify_event(&manifest_ev));

        let loc_ev = create_oap_location_event(
            &OapLocationEventInput {
                content_id: GOLDEN_2_LEAF_OAP_ID.into(),
                announcer_id: Some(pub_id.clone()),
                endpoints: vec![OapLocationEndpoint {
                    protocol: "bittorrent".into(),
                    uri: "magnet:?xt=urn:btih:74315edc8eadb7c1473b4d10134190175f932a36".into(),
                    priority: Some(10),
                }],
                slices: vec!["s00".into()],
                announced_at: Some(1_735_689_600),
                expires_at: Some(1_736_294_400),
            },
            &sk,
        )
        .unwrap();
        assert_eq!(loc_ev.kind, OAP_LOCATION_EVENT_KIND);
        assert!(verify_event(&loc_ev));
    }
}
