//! NIP-01 event type plus finalize/verify (nostr-tools parity):
//! event id = SHA-256 of the JSON serialization of `[0, pubkey, created_at,
//! kind, tags, content]`, signature = BIP-340 Schnorr over the id bytes.

use serde::{Deserialize, Serialize};

use k256::schnorr::{SigningKey, VerifyingKey};

/// True when `secret_key` is a valid non-zero secp256k1 scalar (`1 <= k < n`).
pub fn is_valid_secret_key(secret_key: &[u8; 32]) -> bool {
    SigningKey::from_bytes(secret_key.into()).is_ok()
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::fill(buf).map_err(|e| format!("OS CSPRNG error: {e}"))
}

/// Generate a fresh, valid 32-byte secp256k1 secret key from the OS CSPRNG.
pub fn generate_secret_key() -> Result<[u8; 32], String> {
    for _ in 0..16 {
        let mut bytes = [0u8; 32];
        fill_random_bytes(&mut bytes)?;
        if is_valid_secret_key(&bytes) {
            return Ok(bytes);
        }
    }
    Err("Failed to sample valid secp256k1 secret key".into())
}

/// 32-byte hex pubkey for a secret scalar (BIP-340 x-only).
pub fn pubkey_from_secret(secret_key: &[u8; 32]) -> String {
    let sk = SigningKey::from_bytes(secret_key.into()).expect("secret key is a valid scalar");
    hex::encode(sk.verifying_key().to_bytes())
}

/// Schnorr-sign a raw 32-byte NIP-01 event id (BIP-340 without double-hashing), 64-byte hex.
pub fn sign_id(secret_key: &[u8; 32], id_bytes: &[u8]) -> String {
    let sk = SigningKey::from_bytes(secret_key.into()).expect("secret key is a valid scalar");
    let mut aux_rand = [0u8; 32];
    let _ = getrandom::fill(&mut aux_rand);
    hex::encode(
        sk.sign_raw(id_bytes, &aux_rand)
            .expect("BIP-340 sign_raw cannot fail for valid 32-byte id")
            .to_bytes(),
    )
}

/// Verify a BIP-340 Schnorr signature over a raw 32-byte NIP-01 event id.
pub fn verify_sig(pubkey_hex: &str, id_bytes: &[u8], sig_hex: &str) -> bool {
    let Ok(pk_bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes((&pk_arr).into()) else {
        return false;
    };
    let Ok(sig) = k256::schnorr::Signature::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify_raw(id_bytes, &sig).is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTemplate {
    pub kind: u32,
    pub created_at: i64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub kind: u32,
    pub created_at: i64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// NIP-01 serialization of an event for id computation (compact JSON).
pub fn event_id_bytes(
    pubkey: &str,
    created_at: i64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> Vec<u8> {
    let v = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
    serde_json::to_vec(&v).expect("event serialization cannot fail")
}

/// Compute the event id (64 hex) for an unsigned template + pubkey.
pub fn compute_event_id(
    pubkey: &str,
    created_at: i64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(event_id_bytes(pubkey, created_at, kind, tags, content));
    hex::encode(h.finalize())
}

/// Finalize (create + sign) an event, like nostr-tools `finalizeEvent`.
/// `secret_key` is the 32-byte secp256k1 secret scalar.
pub fn finalize_event(template: &EventTemplate, secret_key: &[u8; 32]) -> Event {
    let pubkey = pubkey_from_secret(secret_key);
    let id = compute_event_id(&pubkey, template.created_at, template.kind, &template.tags, &template.content);
    let id_bytes = hex::decode(&id).expect("sha256 hex is valid");
    let sig = sign_id(secret_key, &id_bytes);
    Event {
        id,
        pubkey,
        kind: template.kind,
        created_at: template.created_at,
        tags: template.tags.clone(),
        content: template.content.clone(),
        sig,
    }
}

/// Strict nostr-tools `verifyEvent` parity: the id must match the
/// serialization of the fields, and the BIP-340 Schnorr signature must verify
/// directly over the raw 32-byte event id.
pub fn verify_event(event: &Event) -> bool {
    let expected = compute_event_id(&event.pubkey, event.created_at, event.kind, &event.tags, &event.content);
    if expected != event.id {
        return false;
    }
    let Ok(id_bytes) = hex::decode(&event.id) else {
        return false;
    };
    if id_bytes.len() != 32 {
        return false;
    }
    verify_sig(&event.pubkey, &id_bytes, &event.sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalize_and_verify_roundtrip() {
        let sk = [7u8; 32];
        let ev = finalize_event(
            &EventTemplate {
                kind: 1,
                created_at: 1735689600,
                tags: vec![vec!["e".into(), "a".repeat(64)]],
                content: "hello".into(),
            },
            &sk,
        );
        assert!(verify_event(&ev));
        // tampering with content invalidates the id → verification fails
        let mut bad = ev.clone();
        bad.content = "hello!".into();
        assert!(!verify_event(&bad));
        // tampering with the signature alone also fails
        let mut bad2 = ev;
        bad2.sig = "00".repeat(64);
        assert!(!verify_event(&bad2));
    }
}