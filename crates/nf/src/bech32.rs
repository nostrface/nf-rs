//! BIP-173 bech32 decode — just enough for `nsec1...` secret keys
//! (parity of nostr-tools nip19.decode for the nsec type).

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

/// Decode a bech32 string into (hrp, 8-bit payload).
pub fn decode_bech32(s: &str) -> Result<(String, Vec<u8>), String> {
    if s.is_empty() || s.len() > 1024 {
        return Err("invalid bech32 string".into());
    }
    let lower = s.to_ascii_lowercase();
    let upper = s.to_ascii_uppercase();
    if s != lower && s != upper {
        return Err("bech32 string is not all lower- or upper-case".into());
    }
    let s = lower.as_str();
    let pos = s.rfind('1').ok_or_else(|| "bech32 string missing '1' separator".to_string())?;
    if pos < 1 || pos + 7 > s.len() {
        return Err("bech32 separator in wrong position".into());
    }
    let hrp = &s[..pos];
    let data_part = &s[pos + 1..];
    let mut data: Vec<u8> = Vec::with_capacity(data_part.len());
    for c in data_part.bytes() {
        let idx = CHARSET
            .iter()
            .position(|x| *x == c)
            .ok_or_else(|| format!("invalid bech32 data character '{}'", c as char))?;
        data.push(idx as u8);
    }
    let mut chk_input = hrp_expand(hrp);
    chk_input.extend_from_slice(&data);
    if polymod(&chk_input) != 1 {
        return Err("bech32 checksum mismatch".into());
    }
    // 5-bit groups -> 8-bit bytes (drop the 6-char checksum)
    let payload = &data[..data.len() - 6];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out: Vec<u8> = Vec::new();
    for &v in payload {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Ok((hrp.to_string(), out))
}

/// decodeSecretKey (apps/cli/src/nsec.ts): nsec1... bech32 or 64-char hex,
/// validated as a non-zero secp256k1 scalar (`1 <= k < n`).
pub fn decode_secret_key(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    let out = if let Some(rest) = trimmed.strip_prefix("nsec1") {
        let _ = rest;
        let (hrp, bytes) = decode_bech32(trimmed)
            .map_err(|_| "decodeSecretKey: not an nsec value".to_string())?;
        if hrp != "nsec" || bytes.len() != 32 {
            return Err("decodeSecretKey: not an nsec value".into());
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&bytes);
        buf
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut buf = [0u8; 32];
        for i in 0..32 {
            buf[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|_| "decodeSecretKey: not an nsec value".to_string())?;
        }
        buf
    } else {
        return Err("decodeSecretKey: expected nsec1... or 64-char hex secret key".into());
    };
    if !nf_core::event::is_valid_secret_key(&out) {
        return Err("decodeSecretKey: secret key is out of secp256k1 scalar range".into());
    }
    Ok(out)
}

/// Encode a bech32 string from (hrp, 8-bit payload) per BIP-173.
pub fn encode_bech32(hrp: &str, data: &[u8]) -> Result<String, String> {
    let hrp_lower = hrp.to_ascii_lowercase();
    if hrp_lower.is_empty() {
        return Err("bech32 hrp cannot be empty".into());
    }
    let mut five_bit: Vec<u8> = Vec::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            five_bit.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        five_bit.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut chk_input = hrp_expand(&hrp_lower);
    chk_input.extend_from_slice(&five_bit);
    chk_input.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&chk_input) ^ 1;
    let mut out = String::with_capacity(hrp_lower.len() + 1 + five_bit.len() + 6);
    out.push_str(&hrp_lower);
    out.push('1');
    for v in five_bit {
        out.push(CHARSET[v as usize] as char);
    }
    for i in 0..6 {
        let idx = ((pm >> (5 * (5 - i))) & 31) as usize;
        out.push(CHARSET[idx] as char);
    }
    Ok(out)
}

pub fn encode_nsec(secret: &[u8; 32]) -> String {
    encode_bech32("nsec", secret).expect("32-byte nsec always encodes")
}

pub fn encode_npub(pubkey_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(pubkey_hex.trim()).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    if bytes.len() != 32 {
        return Err("pubkey must be 32 bytes".into());
    }
    encode_bech32("npub", &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec_and_npub_bech32_roundtrip() {
        let secret = [0x11u8; 32];
        let nsec = encode_nsec(&secret);
        assert!(nsec.starts_with("nsec1"));
        assert_eq!(decode_secret_key(&nsec).unwrap(), secret);

        let pubkey_hex = nf_core::event::pubkey_from_secret(&secret);
        let npub = encode_npub(&pubkey_hex).unwrap();
        assert!(npub.starts_with("npub1"));
        let (hrp, raw) = decode_bech32(&npub).unwrap();
        assert_eq!(hrp, "npub");
        assert_eq!(hex::encode(raw), pubkey_hex);
    }

    #[test]
    fn rejects_invalid_secp256k1_scalars_and_generates_csprng_key() {
        assert!(decode_secret_key(&"00".repeat(32)).is_err());
        assert!(decode_secret_key(&"ff".repeat(32)).is_err());
        let bad_nsec = encode_nsec(&[0u8; 32]);
        assert!(decode_secret_key(&bad_nsec).is_err());

        let fresh = nf_core::event::generate_secret_key().unwrap();
        let nsec = encode_nsec(&fresh);
        assert_eq!(decode_secret_key(&nsec).unwrap(), fresh);
    }
}