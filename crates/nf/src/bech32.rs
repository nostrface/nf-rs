//! BIP-173 bech32 decode — just enough for `nsec1...` secret keys
//! (parity of nostr-tools nip19.decode for the nsec type).

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for i in 0..5 {
            if (top >> i) & 1 != 0 {
                chk ^= GEN[i];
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

/// decodeSecretKey (apps/cli/src/nsec.ts): nsec1... bech32 or 64-char hex.
pub fn decode_secret_key(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("nsec1") {
        let _ = rest;
        let (hrp, bytes) = decode_bech32(trimmed).map_err(|_| "decodeSecretKey: not an nsec value".to_string())?;
        if hrp != "nsec" || bytes.len() != 32 {
            return Err("decodeSecretKey: not an nsec value".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|_| "decodeSecretKey: not an nsec value".to_string())?;
        }
        return Ok(out);
    }
    Err("decodeSecretKey: expected nsec1... or 64-char hex secret key".into())
}