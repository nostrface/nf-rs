//! Port of packages/core/test/schema.test.ts — schema-level validation of
//! kind-2003/2004/2005/1984 events and the swarm-health schema.

use nf_core::event::{finalize_event, verify_event, Event, EventTemplate};
use nf_core::health::{
    classify_health, create_swarm_health_event, latest_swarm_health, parse_swarm_health_event, HealthClass,
};
use nf_core::nip35::{create_model_event, parse_model_event, ModelPublishInput, ModelType};

const SK: [u8; 32] = [4u8; 32];

fn health_input(seeders: i64) -> nf_core::health::SwarmHealthInput {
    nf_core::health::SwarmHealthInput {
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: Some("b".repeat(64)),
        model_id: Some("org/model".into()),
        seeders,
        leechers: 1,
        completed: 3,
        trackers: vec!["udp://tracker.example:1337/announce".into()],
        created_at: Some(1_735_689_600),
        content: None,
    }
}

#[test]
fn health_thresholds() {
    assert_eq!(classify_health(2.0), HealthClass::Endangered);
    assert_eq!(classify_health(3.0), HealthClass::Vulnerable);
    assert_eq!(classify_health(9.0), HealthClass::Vulnerable);
    assert_eq!(classify_health(10.0), HealthClass::Immortal);
    assert_eq!(classify_health(100.0), HealthClass::Immortal);
    assert_eq!(classify_health(0.0), HealthClass::Endangered);
}

#[test]
fn swarm_health_roundtrip() {
    let ev = create_swarm_health_event(&health_input(7), &SK).unwrap();
    assert_eq!(ev.kind, 2005);
    let parsed = parse_swarm_health_event(&ev).unwrap();
    assert_eq!(parsed.info_hash_hex, "a".repeat(40));
    assert_eq!(parsed.info_hash_v2_hex, Some("b".repeat(64)));
    assert_eq!(parsed.seeders, 7);
    assert_eq!(parsed.leechers, 1);
    assert_eq!(parsed.completed, 3);
    assert_eq!(parsed.scraped_at, 1_735_689_600);
    assert_eq!(parsed.health, HealthClass::Vulnerable);
    assert_eq!(parsed.trackers, vec!["udp://tracker.example:1337/announce".to_string()]);
    assert_eq!(parsed.model_id.as_deref(), Some("org/model"));
}

#[test]
fn swarm_health_rejects_bad_signature() {
    let mut ev = create_swarm_health_event(&health_input(7), &SK).unwrap();
    ev.content = "tampered".into();
    assert!(parse_swarm_health_event(&ev).is_none());
}

#[test]
fn plain_seeding_status_not_swarm_health() {
    // kind 2005 without source=tracker-scrape is a seeding status
    let ev = nf_core::social::create_seeding_status_event(
        &nf_core::social::SeedingStatusInput {
            info_hash_hex: "a".repeat(40),
            model_id: "org/model".into(),
            note: None,
            slices: vec![],
            created_at: Some(1_735_689_600),
        },
        &SK,
    )
    .unwrap();
    assert!(parse_swarm_health_event(&ev).is_none());
}

#[test]
fn latest_swarm_health_picks_newest_per_infohash() {
    let mut old = health_input(2);
    old.created_at = Some(100);
    let mut newer = health_input(9);
    newer.created_at = Some(200);
    let old_ev = create_swarm_health_event(&old, &SK).unwrap();
    let newer_ev = create_swarm_health_event(&newer, &SK).unwrap();
    let events = vec![newer_ev.clone(), old_ev.clone()];
    let latest = latest_swarm_health(&events, None);
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].1.seeders, 9);
    assert_eq!(latest[0].0, "a".repeat(40));

    // trusted pubkeys filter
    let mut other = health_input(5);
    other.created_at = Some(300);
    let other_ev = create_swarm_health_event(&other, &[5u8; 32]).unwrap();
    let events = vec![newer_ev, old_ev, other_ev];
    let latest = latest_swarm_health(&events, Some(&[nf_core::social::create_seeding_status_event(
        &nf_core::social::SeedingStatusInput { info_hash_hex: "a".repeat(40), model_id: "x".into(), note: None, slices: vec![], created_at: None },
        &[5u8; 32],
    ).unwrap().pubkey]));
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].1.seeders, 5);
}

#[test]
fn model_event_schema_defaults() {
    let input = ModelPublishInput {
        title: "T".into(),
        model_id: "org/model".into(),
        info_hash_hex: "c".repeat(40),
        ..Default::default()
    };
    let ev = create_model_event(&input, &SK).unwrap();
    let parsed = parse_model_event(&ev).unwrap();
    assert_eq!(parsed.model_type, ModelType::Model);
    assert_eq!(parsed.total_size, 0);
    assert!(parsed.info_hash_v2.is_none());
    assert!(parsed.formats.is_empty());
    assert!(parsed.revision.is_none());
    assert!(verify_event(&ev));
}

#[test]
fn event_id_is_sha256_of_nip01_serialization() {
    let ev = finalize_event(
        &EventTemplate { kind: 1, created_at: 1_735_689_600, tags: vec![vec!["t".into(), "x".into()]], content: "hi".into() },
        &SK,
    );
    use sha2::{Digest, Sha256};
    let ser = serde_json::to_string(&serde_json::json!([
        0, ev.pubkey, 1_735_689_600, 1, ev.tags, "hi"
    ]))
    .unwrap();
    let expected = hex::encode(Sha256::digest(ser.as_bytes()));
    assert_eq!(ev.id, expected);
    assert!(verify_event(&ev));
}