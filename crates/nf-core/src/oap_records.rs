//! Native OAP records carried in signed Nostr envelopes.
use crate::event::{finalize_event, pubkey_from_secret, sign_id, Event, EventTemplate};
use crate::nip35::ModelFile;
use crate::oap::{
    compare_oap_paths_component_wise, compute_oap_tree_sha256, should_exclude_oap_path,
    OAP_LOCATION_EVENT_KIND, OAP_MANIFEST_EVENT_KIND, OAP_VERSION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_INTEGER: u64 = (1 << 53) - 1;

pub struct OapArchive<'a> {
    pub title: &'a str,
    pub logical_item_id: &'a str,
    pub magnet: &'a str,
    pub files: &'a [ModelFile],
    pub created_at: i64,
    /// Select detached mode. Serve the returned tree before publishing.
    pub tree_base_url: Option<&'a str>,
}

pub struct OapRecords {
    pub keyset: Event,
    pub manifest: Event,
    pub location: Event,
    /// Public URL and canonical JSON for a detached tree.
    pub tree: Option<(String, String)>,
}

// All keys here are fixed ASCII strings. Sort explicitly even when another
// workspace dependency enables serde_json's preserve_order feature.
fn canonical(record: &mut Value) -> String {
    record.sort_all_objects();
    record.to_string()
}

fn sign_record(
    record: &mut Value,
    field: &str,
    prefix: &str,
    domain: &str,
    sk: &[u8; 32],
) -> String {
    let preimage = format!("OAP-{domain}-ID-v0.5\0{}", canonical(record));
    let id = format!(
        "{prefix}:blake3:{}",
        blake3::hash(preimage.as_bytes()).to_hex()
    );
    record[field] = json!(id);
    let message = format!("OAP-{domain}-v0.5\0{}", canonical(record));
    let sig = sign_id(sk, &Sha256::digest(message.as_bytes()));
    record["signatures"] = json!([{"key_id":"bridge-0","alg":"secp256k1-schnorr","sig":sig}]);
    id
}

pub fn create_oap_archive_events(
    input: &OapArchive<'_>,
    sk: &[u8; 32],
) -> Result<OapRecords, String> {
    k256::schnorr::SigningKey::from_bytes(sk.into()).map_err(|_| "invalid signing key")?;
    let pubkey = pubkey_from_secret(sk);
    let cid = compute_oap_tree_sha256(input.files).ok_or("incomplete OAP tree")?;
    let created = input.created_at;
    let item = input.logical_item_id;
    let (domain, name) = item
        .strip_prefix("oap-item:")
        .and_then(|s| s.split_once(':'))
        .ok_or("invalid item")?;
    if input.title.is_empty()
        || !input.magnet.starts_with("magnet:?")
        || created < 0
        || created as u64 > MAX_INTEGER - 604800
        || domain.is_empty()
        || name.is_empty()
        || !domain
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
    {
        return Err("invalid OAP archive".into());
    }
    let mut files: Vec<_> = input
        .files
        .iter()
        .filter(|f| !should_exclude_oap_path(&f.name))
        .collect();
    files.sort_by(|a, b| compare_oap_paths_component_wise(&a.name, &b.name));
    let size = files
        .iter()
        .try_fold(0u64, |n, f| n.checked_add(f.size))
        .filter(|n| *n <= MAX_INTEGER)
        .ok_or("invalid OAP tree size")?;
    let entries: Vec<_> = files
        .iter()
        .map(|f| {
            json!({
                "path": f.name, "size":f.size,
                "hash":format!("sha256:{}",f.sha256.as_deref().unwrap().to_ascii_lowercase())
            })
        })
        .collect();

    let mut genesis = json!({
        "oap_version":OAP_VERSION, "type":"keyset","policy":"classical_witness",
        "created_at":0,"sequence":0,"keys":[{"alg":"secp256k1-schnorr",
        "key_id":"bridge-0","pubkey":pubkey,"usage":["sign_manifest","sign_event","sign_location"]}]
    });
    let publisher = sign_record(&mut genesis, "publisher_id", "oap-pub", "KEYSET", sk);
    let mut content = json!({"id":cid,"kind":"tree","hash_alg":"sha256","total_size":size,"file_count":entries.len()});
    let mut metadata = json!({"title":input.title});
    let tree = if let Some(base) = input.tree_base_url {
        let url = base
            .parse::<ureq::http::Uri>()
            .map_err(|_| "invalid tree URL")?;
        if url.scheme_str() != Some("https")
            || url.host().is_none()
            || base.contains(['@', '?', '#'])
        {
            return Err("expected a public HTTPS tree directory".into());
        }
        let mut tree = json!({"type":"tree","oap_version":OAP_VERSION,"hash_alg":"sha256",
            "content_id":cid,"total_size":size,"file_count":entries.len(),"entries":entries});
        let data = format!("OAP-TREEOBJ-v0.5\0{}", canonical(&mut tree));
        let id = format!(
            "oap-treeobj:blake3:{}",
            blake3::hash(data.as_bytes()).to_hex()
        );
        tree["tree_object_id"] = json!(id);
        let url = format!("{}/{id}.json", base.trim_end_matches('/'));
        content["tree_mode"] = json!("detached");
        content["tree_object_id"] = json!(id);
        metadata["extensions"] = json!({"org.nostrface.tree":{"url":url}});
        Some((url, canonical(&mut tree)))
    } else {
        content["tree_mode"] = json!("inline");
        content["entries"] = Value::Array(entries);
        None
    };
    let mut manifest = json!({"type":"manifest","oap_version":OAP_VERSION,"publisher_id":publisher,
        "keyset_sequence":0,"logical_item_id":item,"created_at":created,"metadata":metadata,"content":content});
    let mid = sign_record(&mut manifest, "manifest_id", "oap-manifest", "MANIFEST", sk);
    let expires = created + 604800;
    let mut location = json!({"type":"location","oap_version":OAP_VERSION,"announcer_id":publisher,
        "keyset_sequence":0,"created_at":created,"expires_at":expires,"content_id":cid,"manifest_id":mid,
        "endpoints":[{"transport":"bittorrent","magnet":input.magnet}]});
    sign_record(&mut location, "location_id", "oap-loc", "LOCATION", sk);

    let wrap = |kind, record: &mut Value, extra: &[(&str, &str)]| {
        let tags = [("oap", OAP_VERSION), ("p_oap", publisher.as_str())]
            .iter()
            .chain(extra)
            .map(|(k, v)| vec![k.to_string(), v.to_string()])
            .collect();
        finalize_event(
            &EventTemplate {
                kind,
                created_at: created,
                tags,
                content: canonical(record),
            },
            sk,
        )
    };
    Ok(OapRecords {
        keyset: wrap(
            OAP_MANIFEST_EVENT_KIND,
            &mut genesis,
            &[
                ("t_oap", "keyset"),
                ("m", "inline"),
                ("x", &publisher[publisher.len() - 64..]),
            ],
        ),
        manifest: wrap(
            OAP_MANIFEST_EVENT_KIND,
            &mut manifest,
            &[
                ("c_oap", &cid),
                ("t_oap", "manifest"),
                ("m", "inline"),
                ("x", &mid[mid.len() - 64..]),
                ("i_oap", item),
                ("t", "ai-models"),
            ],
        ),
        location: wrap(
            OAP_LOCATION_EVENT_KIND,
            &mut location,
            &[
                ("c_oap", &cid),
                ("d", &format!("{cid}:{publisher}")),
                ("expiration", &expires.to_string()),
            ],
        ),
        tree,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::verify_event;
    #[test]
    fn matches_typescript_and_oap_go() {
        for (base, mid, lid) in [
            (
                None,
                "d21e9ea6a69cdabdfda2942b8533c3a93dd9fd0876f9a978622e116eabacd5e1",
                "3477b01c02c0ae961bb29473ba53dde958f461eb6bc6cbec3fe81098e136bc80",
            ),
            (
                Some("https://example.org/trees"),
                "03eaa8a57704721a254b011e23b1019c9a5167373483b2f067d7f1eec4bd6f73",
                "415f2cc49b403743d0a0cd57aa049e305acd70d2c2f6064429473f624af0c427",
            ),
        ] {
            let records = create_oap_archive_events(
                &OapArchive {
                    title: "Test",
                    logical_item_id: "oap-item:ai:test/foo",
                    created_at: 1735689600,
                    tree_base_url: base,
                    magnet: &format!("magnet:?xt=urn:btih:{}", "a".repeat(40)),
                    files: &[ModelFile {
                        name: "a.txt".into(),
                        size: 5,
                        sha256: Some(
                            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
                                .into(),
                        ),
                        pieces_root: None,
                    }],
                },
                &[1; 32],
            )
            .unwrap();
            for event in [&records.keyset, &records.manifest, &records.location] {
                assert!(verify_event(event));
                let record: Value = serde_json::from_str(&event.content).unwrap();
                assert!(record["signatures"][0]["sig"].is_string());
            }
            assert!(records
                .manifest
                .content
                .contains(&format!("oap-manifest:blake3:{mid}")));
            assert!(records
                .location
                .content
                .contains(&format!("oap-loc:blake3:{lid}")));
            if base.is_some() {
                let (url, tree) = records.tree.unwrap();
                assert!(records.manifest.content.contains(&url));
                assert!(tree.contains("oap-treeobj:blake3:66c776142eca1e50a40dbac9e05a484b59dbc7d5929a4128222bfab88e1c41a2"));
            }
        }
    }
}
