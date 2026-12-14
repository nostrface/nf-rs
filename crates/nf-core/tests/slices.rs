//! Port of packages/core/test/slices.test.ts.

use std::collections::HashSet;

use nf_core::nip35::ParsedModelFile;
use nf_core::slices::{
    compute_slice_coverage, find_slice, normalize_slice_id, partition_model_slices,
};
use nf_core::social::{
    create_seeding_status_event, parse_seeding_status_event, SeedingStatusInput,
};

const GIB: u64 = 1024 * 1024 * 1024;

fn mk_file(name: &str, size: u64) -> ParsedModelFile {
    ParsedModelFile {
        name: name.to_string(),
        size,
        sha256: None,
        pieces_root: None,
    }
}

#[test]
fn partitions_multi_shard_64gib_model_deterministically() {
    let mut files = vec![mk_file("README.md", 4096), mk_file("config.json", 1024)];
    for i in 1..=14 {
        files.push(mk_file(
            &format!("model-{i:05}-of-00014.safetensors"),
            (4.6 * GIB as f64).round() as u64,
        ));
    }
    files.push(mk_file("tokenizer.json", 2 * 1024 * 1024));

    let slices = partition_model_slices(&files, Some(8 * GIB));
    assert!(slices.len() >= 8);
    assert_eq!(slices[0].id, "s00");

    let flattened: Vec<&str> = slices
        .iter()
        .flat_map(|s| s.files.iter().map(|f| f.name.as_str()))
        .collect();
    assert_eq!(flattened.len(), files.len());
    let uniq: HashSet<&str> = flattened.iter().copied().collect();
    assert_eq!(uniq.len(), files.len());

    // Deterministic across reversed input order
    let mut rev = files.clone();
    rev.reverse();
    let rev_slices = partition_model_slices(&rev, Some(8 * GIB));
    assert_eq!(rev_slices, slices);
}

#[test]
fn handles_oversized_single_files_and_normalizes_slice_ids() {
    let files = vec![
        mk_file("a.json", 100),
        mk_file("huge.gguf", 22 * GIB),
        mk_file("z.txt", 50),
    ];
    let slices = partition_model_slices(&files, Some(8 * GIB));
    let ids: Vec<&str> = slices.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["s00", "s01", "s02"]);
    assert_eq!(slices[1].files[0].name, "huge.gguf");

    assert_eq!(normalize_slice_id("s1").as_deref(), Some("s01"));
    assert_eq!(normalize_slice_id("1").as_deref(), Some("s01"));
    assert_eq!(normalize_slice_id("S02").as_deref(), Some("s02"));
    assert_eq!(normalize_slice_id("nope"), None);
    assert_eq!(find_slice(&slices, "1").map(|s| s.id.as_str()), Some("s01"));
    assert!(find_slice(&slices, "s99").is_none());
}

#[test]
fn computes_decentralized_slice_coverage_from_tracker_and_kind2005() {
    let files = vec![
        mk_file("shard-1.safetensors", 6 * GIB),
        mk_file("shard-2.safetensors", 6 * GIB),
        mk_file("shard-3.safetensors", 6 * GIB),
    ];
    let slices = partition_model_slices(&files, Some(8 * GIB));
    assert_eq!(
        slices.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
        vec!["s00", "s01", "s02"]
    );

    let now = 1_800_000_000i64;
    let hash = "a".repeat(40);
    let sk1 = [11u8; 32];
    let sk2 = [12u8; 32];
    let sk3 = [13u8; 32];

    let st1 = parse_seeding_status_event(
        &create_seeding_status_event(
            &SeedingStatusInput {
                info_hash_hex: hash.clone(),
                model_id: "org/m".into(),
                note: None,
                slices: vec!["s00".into(), "s1".into()],
                created_at: Some(now - 60),
            },
            &sk1,
        )
        .unwrap(),
    )
    .unwrap();
    let st2 = parse_seeding_status_event(
        &create_seeding_status_event(
            &SeedingStatusInput {
                info_hash_hex: hash.clone(),
                model_id: "org/m".into(),
                note: None,
                slices: vec!["s01".into(), "s02".into()],
                created_at: Some(now - 30),
            },
            &sk2,
        )
        .unwrap(),
    )
    .unwrap();
    let st3_stale = parse_seeding_status_event(
        &create_seeding_status_event(
            &SeedingStatusInput {
                info_hash_hex: hash,
                model_id: "org/m".into(),
                note: None,
                slices: vec![],
                created_at: Some(now - 10 * 86_400),
            },
            &sk3,
        )
        .unwrap(),
    )
    .unwrap();

    assert_eq!(st1.slices, vec!["s00".to_string(), "s01".to_string()]);
    assert_eq!(st2.slices, vec!["s01".to_string(), "s02".to_string()]);
    assert!(st3_stale.slices.is_empty());

    let cov = compute_slice_coverage(
        &slices,
        0,
        &[st1, st2, st3_stale],
        Some(7 * 86_400),
        Some(now),
    );
    assert_eq!(cov.total_slices, 3);
    assert_eq!(cov.covered_slices, 3);
    assert_eq!(cov.coverage_pct, 100);
    assert_eq!(cov.full_nodes, 0);
    assert_eq!(cov.partial_nodes, 2);
    assert_eq!(cov.min_replication, 1);
    assert_eq!(
        cov.slices.iter().map(|r| r.total_seeders).collect::<Vec<_>>(),
        vec![1, 2, 1]
    );
}
