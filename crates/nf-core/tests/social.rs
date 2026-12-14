//! Port of packages/core/test/social.test.ts.

use nf_core::social::{
    classify_trust, create_comment_event, create_report_event, create_seeding_status_event, parse_comment_event,
    parse_report_event, parse_seeding_status_event, verify_signed_event, CommentInput, ReportInput, SeedingStatusInput,
    TrustAssessmentInput, TrustLevel,
};
use nf_core::event::{finalize_event, verify_event, Event, EventTemplate};

const SK: [u8; 32] = [2u8; 32];
const OTHER_SK: [u8; 32] = [3u8; 32];

fn hex64(ch: u8) -> String {
    // 64 hex chars, e.g. 0xaa -> "aa" repeated 32 times
    format!("{ch:02x}").repeat(32)
}

#[test]
fn verify_signed_event_rejects_tampered() {
    let ev = finalize_event(
        &EventTemplate { kind: 1, created_at: 1_735_689_600, tags: vec![], content: "hi".into() },
        &SK,
    );
    assert!(verify_signed_event(Some(&ev)));
    let mut bad = ev.clone();
    bad.content = "hi!".into();
    assert!(!verify_signed_event(Some(&bad)));
    assert!(!verify_signed_event(None));
}

#[test]
fn comment_roundtrip() {
    let input = CommentInput {
        root_event_id: hex64(0xaa),
        root_relay_hint: Some("wss://relay.example".into()),
        model_address: Some("org/model".into()),
        publisher_pubkey: Some(hex64(0xbb)),
        content: "Great model, seeding!".into(),
        created_at: Some(1_735_689_600),
    };
    let ev = create_comment_event(&input, &SK).unwrap();
    assert_eq!(ev.kind, 2004);
    let parsed = parse_comment_event(&ev).unwrap();
    assert_eq!(parsed.root_event_id, hex64(0xaa));
    assert_eq!(parsed.model_address.as_deref(), Some("org/model"));
    assert_eq!(parsed.publisher_pubkey.as_deref(), Some(hex64(0xbb).as_str()));
    assert_eq!(parsed.content, "Great model, seeding!");

    // invalid root id
    let mut bad = input.clone();
    bad.root_event_id = "xyz".into();
    assert!(create_comment_event(&bad, &SK).is_err());
}

#[test]
fn seeding_status_roundtrip() {
    let input = SeedingStatusInput {
        info_hash_hex: "a".repeat(40),
        model_id: "org/model".into(),
        note: Some("nf 0.1".into()),
        slices: vec!["s00".into(), "S3".into(), "3".into()],
        created_at: Some(1_735_689_600),
    };
    let ev = create_seeding_status_event(&input, &SK).unwrap();
    assert_eq!(ev.kind, 2005);
    let parsed = parse_seeding_status_event(&ev).unwrap();
    assert_eq!(parsed.info_hash_hex, "a".repeat(40));
    assert_eq!(parsed.model_id, "org/model");
    assert_eq!(parsed.note, "nf 0.1");
    assert_eq!(parsed.slices, vec!["s00".to_string(), "s03".to_string()]);

    // tampered → rejected
    let mut bad = ev.clone();
    bad.content = "tampered".into();
    assert!(parse_seeding_status_event(&bad).is_none());
}

#[test]
fn report_roundtrip() {
    let input = ReportInput {
        report_type: "spam".into(),
        event_id: hex64(0xcc),
        target_pubkey: hex64(0xdd),
        info_hash_hex: Some("b".repeat(40)),
        relay_hint: Some("wss://relay.example".into()),
        created_at: Some(1_735_689_600),
    };
    let ev = create_report_event(&input, &SK).unwrap();
    assert_eq!(ev.kind, 1984);
    let parsed = parse_report_event(&ev).unwrap();
    assert_eq!(parsed.report_type, "spam");
    assert_eq!(parsed.reported_event_id, hex64(0xcc));
    assert_eq!(parsed.target_pubkey, hex64(0xdd));
    assert_eq!(parsed.info_hash_hex.as_deref(), Some("b".repeat(40).as_str()));

    // invalid event id
    let mut bad = input.clone();
    bad.event_id = "nope".into();
    assert!(create_report_event(&bad, &SK).is_err());
}

#[test]
fn classify_trust_levels() {
    let input = TrustAssessmentInput {
        event: finalize_event(
            &EventTemplate { kind: 2003, created_at: 1_735_689_600, tags: vec![], content: String::new() },
            &SK,
        ),
        followed: true,
        hashes_published: Some(true),
        download_verified: Some(true),
    };
    let a = classify_trust(&input);
    assert_eq!(a.level, TrustLevel::Verified);
    assert!(a.signature_valid);

    let mut unfollowed = input.clone();
    unfollowed.followed = false;
    let b = classify_trust(&unfollowed);
    assert_eq!(b.level, TrustLevel::Followed);

    let mut bad = input.clone();
    bad.download_verified = Some(false);
    let c = classify_trust(&bad);
    assert_eq!(c.level, TrustLevel::LowTrust);
    assert!(c.warnings.iter().any(|w| w.contains("do NOT match")));

    let mut no_hashes = input.clone();
    no_hashes.hashes_published = Some(false);
    let d = classify_trust(&no_hashes);
    assert_eq!(d.level, TrustLevel::LowTrust);
    assert!(d.warnings.iter().any(|w| w.contains("did not publish")));

    let mut bad_sig = input;
    bad_sig.event.content = "tampered".into();
    let e = classify_trust(&bad_sig);
    assert_eq!(e.level, TrustLevel::LowTrust);
    assert!(!e.signature_valid);
    assert!(e.warnings.iter().any(|w| w.contains("signature invalid")));
}

#[test]
fn wrong_signature_key_rejected() {
    let ev = create_seeding_status_event(
        &SeedingStatusInput { info_hash_hex: "a".repeat(40), model_id: "org/model".into(), note: None, slices: vec![], created_at: None },
        &OTHER_SK,
    )
    .unwrap();
    assert!(verify_event(&ev)); // signed by OTHER_SK
    let mut bad = ev;
    bad.pubkey = hex64(0xaa); // claim someone else
    assert!(!verify_signed_event(Some(&bad)));
}