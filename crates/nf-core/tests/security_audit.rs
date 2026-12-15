use std::time::{SystemTime, UNIX_EPOCH};

use nf_core::event::{finalize_event, EventTemplate};
use nf_core::nip35::{parse_model_event, MODEL_EVENT_KIND};

fn signed_model_event(created_at: i64, model_id: &str, info_hash: &str, extra_tags: Vec<Vec<String>>) -> nf_core::event::Event {
    let sk = [0x11u8; 32];
    let mut tags = vec![
        vec!["title".into(), "Audit Test".into()],
        vec!["d".into(), model_id.into()],
        vec!["x".into(), info_hash.into()],
    ];
    tags.extend(extra_tags);
    finalize_event(
        &EventTemplate {
            kind: MODEL_EVENT_KIND,
            created_at,
            tags,
            content: String::new(),
        },
        &sk,
    )
}

#[test]
fn h2_rejects_non_hex_infohash_traversal() {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let ev = signed_model_event(now, "evil/traversal", "../../etc/passwd", vec![]);
    assert!(parse_model_event(&ev).is_none());
}

#[test]
fn h1_rejects_far_future_timestamp() {
    let valid_hash = "aa".repeat(20);
    let ev = signed_model_event(4_102_444_800, "evil/future", &valid_hash, vec![]);
    assert!(parse_model_event(&ev).is_none());
}

#[test]
fn valid_event_still_parses_cleanly() {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let valid_hash = "bb".repeat(20);
    let valid_sha = "cc".repeat(32);
    let ev = signed_model_event(
        now,
        "good/model",
        &valid_hash,
        vec![
            vec!["file".into(), "model.gguf".into(), "1024".into()],
            vec!["sha256".into(), "model.gguf".into(), valid_sha.clone()],
        ],
    );
    let parsed = parse_model_event(&ev).expect("valid model event must parse");
    assert_eq!(parsed.info_hash_hex, valid_hash);
    assert_eq!(parsed.files[0].sha256.as_deref(), Some(valid_sha.as_str()));
}
