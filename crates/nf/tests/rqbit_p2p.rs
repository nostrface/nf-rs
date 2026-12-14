//! Live end-to-end BitTorrent P2P integration test powered by `librqbit` 9.x.
//!
//! Proves that a BEP-52 hybrid torrent built by `nf-core` with PirateFace
//! `PACKING_SPEC v1` indexed BEP-47 `.pad/<n>-<len>` padding files transfers
//! cleanly between two real `RqbitEngine` instances over TCP with an active
//! upload rate cap, exact byte-for-byte verification, and ZERO `.pad/` files
//! materialized on disk.

use std::time::Duration;

use nf::rqbit_engine::{RqbitEngine, RqbitEngineOptions, RqbitSource};
use nf_core::hybrid::{
    create_hybrid_torrent, CreationDate, FileSource, HybridFileSource, HybridTorrentOptions,
    PadStyle,
};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "nf-rs-rqbit-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn rqbit_seed_and_fetch_hybrid_with_virtual_indexed_pads() {
    let root = temp_dir("hybrid-pads");
    let seed_dir = root.join("seed");
    let leech_dir = root.join("leech");
    std::fs::create_dir_all(seed_dir.join("sub")).unwrap();
    std::fs::create_dir_all(&leech_dir).unwrap();

    // Unaligned multi-file + nested subdir → triggers BEP-47 indexed pads
    let payload_a: Vec<u8> = (0..(512 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
    let payload_b = b"nested-bep52-payload-librqbit-rust".to_vec();
    std::fs::write(seed_dir.join("weights.bin"), &payload_a).unwrap();
    std::fs::write(seed_dir.join("sub/config.json"), &payload_b).unwrap();

    let hybrid = create_hybrid_torrent(&HybridTorrentOptions {
        name: "test-hybrid".into(),
        files: vec![
            HybridFileSource {
                path: "weights.bin".into(),
                source: FileSource::Path(seed_dir.join("weights.bin")),
                length: Some(payload_a.len()),
            },
            HybridFileSource {
                path: "sub/config.json".into(),
                source: FileSource::Path(seed_dir.join("sub/config.json")),
                length: Some(payload_b.len()),
            },
        ],
        piece_length: 256 * 1024,
        creation_date: CreationDate::Omit,
        pad_last_file: true,
        pad_style: PadStyle::Indexed,
        sha256: true,
        ..Default::default()
    })
    .expect("create hybrid torrent");

    let seeder = RqbitEngine::new(
        seed_dir.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: Some(5 * 1024 * 1024),
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .expect("start seeder");

    let seed_handle = seeder
        .seed_torrent(hybrid.torrent.clone(), &seed_dir, vec![])
        .expect("seed torrent");
    assert!(seed_handle.is_complete(), "seeder must pass full piece verification");

    let seeder_addr = seeder.listen_addr().expect("seeder listen_addr");

    let leecher = RqbitEngine::new(
        leech_dir.clone(),
        RqbitEngineOptions {
            listen_port: Some(0),
            loopback_only: true,
            dht: false,
            disable_trackers: true,
            upload_limit: None,
            download_limit: None,
            max_conns: Some(16),
        },
    )
    .expect("start leecher");

    let outcome = leecher
        .fetch_torrent(
            RqbitSource::TorrentBytes(hybrid.torrent.clone()),
            &leech_dir,
            vec![],
            vec![seeder_addr],
            Duration::from_secs(15),
            Duration::from_secs(15),
        )
        .expect("fetch torrent");
    assert!(outcome.complete, "leecher did not complete: {outcome:?}");

    assert_eq!(std::fs::read(leech_dir.join("weights.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(leech_dir.join("sub/config.json")).unwrap(), payload_b);
    assert!(!leech_dir.join(".pad").exists(), "BEP-47 .pad/ must never leak onto disk");
    assert!(seed_handle.uploaded_bytes() > 0, "seeder must report real uploaded bytes");

    leecher.shutdown();
    seeder.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
