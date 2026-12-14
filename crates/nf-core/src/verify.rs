//! SHA-256 file verification with tamper detection.
//! Rust parity of `packages/core/src/verify.ts`.

use sha2::{Digest, Sha256};

/// Streaming SHA-256 of a file, lowercase hex.
pub fn sha256_file(path: &str) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    Verified,
    Tampered,
    Missing,
    NoHashPublished,
    ReadError,
}

impl VerifyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerifyStatus::Verified => "verified",
            VerifyStatus::Tampered => "tampered",
            VerifyStatus::Missing => "missing",
            VerifyStatus::NoHashPublished => "no-hash-published",
            VerifyStatus::ReadError => "read-error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileVerifyResult {
    pub name: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub status: VerifyStatus,
}

pub fn verify_file(path: &str, expected_hex: &str) -> Result<FileVerifyResult, std::io::Error> {
    let actual = sha256_file(path)?;
    let status = if actual.to_lowercase() == expected_hex.to_lowercase() {
        VerifyStatus::Verified
    } else {
        VerifyStatus::Tampered
    };
    Ok(FileVerifyResult {
        name: path.to_string(),
        expected: Some(expected_hex.to_lowercase()),
        actual: Some(actual),
        status,
    })
}

/// Verify every file of a downloaded model against the hashes published in
/// the kind-2003 event. Each entry's `name` is resolved via `resolve_path`.
pub fn verify_model_files(
    files: &[PublishedFile],
    resolve_path: impl Fn(&str) -> String,
) -> Vec<FileVerifyResult> {
    let mut results: Vec<FileVerifyResult> = Vec::new();
    for f in files {
        let path = resolve_path(&f.name);
        let Some(expected) = &f.sha256 else {
            results.push(FileVerifyResult {
                name: f.name.clone(),
                expected: None,
                actual: None,
                status: VerifyStatus::NoHashPublished,
            });
            continue;
        };
        // Report the published relative name, not the resolved absolute path.
        match verify_file(&path, expected) {
            Ok(mut r) => {
                r.name = f.name.clone();
                results.push(r);
            }
            Err(_) => results.push(FileVerifyResult {
                name: f.name.clone(),
                expected: Some(expected.to_lowercase()),
                actual: None,
                status: VerifyStatus::Missing,
            }),
        }
    }
    results
}

#[derive(Debug, Clone)]
pub struct PublishedFile {
    pub name: String,
    pub sha256: Option<String>,
}

pub fn all_verified(results: &[FileVerifyResult]) -> bool {
    !results.is_empty() && results.iter().all(|r| r.status == VerifyStatus::Verified)
}