//! Port of packages/core/test/verify.test.ts.

use std::io::Write;

use nf_core::verify::{all_verified, sha256_file, verify_file, verify_model_files, FileVerifyResult, PublishedFile, VerifyStatus};

fn write_file(path: &str, content: &[u8]) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(content).unwrap();
}

fn temp_path(name: &str) -> String {
    std::env::temp_dir()
        .join(format!("nf-core-verify-{}-{}", std::process::id(), name))
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn sha256_file_matches_known_vector() {
    let p = temp_path("vector.bin");
    write_file(&p, b"abc");
    let h = sha256_file(&p).unwrap();
    assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn sha256_file_streaming_large() {
    // 1 MiB of a pattern; hash must be deterministic
    let p = temp_path("big.bin");
    let content = vec![0xABu8; 1024 * 1024];
    write_file(&p, &content);
    let h1 = sha256_file(&p).unwrap();
    let h2 = sha256_file(&p).unwrap();
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn verify_file_verifies_and_detects_tamper() {
    let p = temp_path("payload.bin");
    write_file(&p, b"hello world");
    let good = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    let r = verify_file(&p, good).unwrap();
    assert_eq!(r.status, VerifyStatus::Verified);

    // one byte tampered
    write_file(&p, b"hello world!");
    let r = verify_file(&p, good).unwrap();
    assert_eq!(r.status, VerifyStatus::Tampered);
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn verify_model_files_all_verified() {
    let dir = std::env::temp_dir().join(format!("nf-core-verify-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let f1 = dir.join("a.bin");
    let f2 = dir.join("b.bin");
    write_file(f1.to_str().unwrap(), b"one");
    write_file(f2.to_str().unwrap(), b"two");
    let h1 = "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed";
    let h2 = "3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3";
    let files = vec![
        PublishedFile { name: "a.bin".into(), sha256: Some(h1.into()) },
        PublishedFile { name: "b.bin".into(), sha256: Some(h2.into()) },
    ];
    let results = verify_model_files(&files, |name| dir.join(name).to_str().unwrap().to_string());
    assert_eq!(results.len(), 2);
    assert!(all_verified(&results));
    assert!(results.iter().all(|r| r.status == VerifyStatus::Verified));
    std::fs::remove_file(&f1).unwrap();
    std::fs::remove_file(&f2).unwrap();
}

#[test]
fn verify_model_files_missing_and_tampered() {
    let dir = std::env::temp_dir().join(format!("nf-core-verify-m-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let f = dir.join("x.bin");
    write_file(f.to_str().unwrap(), b"data");
    let files = vec![
        PublishedFile { name: "x.bin".into(), sha256: Some("00".repeat(32)) }, // wrong hash
        PublishedFile { name: "gone.bin".into(), sha256: Some("11".repeat(32)) }, // missing
        PublishedFile { name: "nohash.bin".into(), sha256: None },
    ];
    let results = verify_model_files(&files, |name| dir.join(name).to_str().unwrap().to_string());
    assert_eq!(results[0].status, VerifyStatus::Tampered);
    assert_eq!(results[1].status, VerifyStatus::Missing);
    assert_eq!(results[2].status, VerifyStatus::NoHashPublished);
    assert!(!all_verified(&results));
    std::fs::remove_file(&f).unwrap();
}

#[test]
fn all_verified_false_for_empty() {
    assert!(!all_verified(&[]));
    assert!(!all_verified(&[FileVerifyResult {
        name: "a".into(),
        expected: None,
        actual: None,
        status: VerifyStatus::Tampered,
    }]));
}