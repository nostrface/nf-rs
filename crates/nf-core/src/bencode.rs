//! Minimal bencoder (BEP-3) + decoder sufficient for .torrent metainfo
//! creation, infohash computation and fixture parsing.
//!
//! Rust parity of `packages/core/src/bencode.ts`. Strings and raw byte
//! strings are kept distinct: [`Bencodable::Str`] is UTF-8 encoded with a
//! length prefix, [`Bencodable::Bytes`] is emitted as-is (pre-bencoded
//! content) unless wrapped by [`bencode_raw_string`].

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq)]
pub enum Bencodable {
    Int(i64),
    Str(String),
    /// Pre-bencoded raw bytes: emitted as-is.
    Bytes(Vec<u8>),
    List(Vec<Bencodable>),
    /// Insertion-ordered dict; keys are sorted by raw UTF-8 bytes at encode.
    Dict(Vec<(String, Bencodable)>),
}

impl Bencodable {
    pub fn set(&mut self, key: &str, value: Bencodable) {
        if let Bencodable::Dict(entries) = self {
            for e in entries.iter_mut() {
                if e.0 == key {
                    e.1 = value;
                    return;
                }
            }
            entries.push((key.to_string(), value));
        }
    }

    pub fn get(&self, key: &str) -> Option<&Bencodable> {
        if let Bencodable::Dict(entries) = self {
            entries.iter().find(|e| e.0 == key).map(|e| &e.1)
        } else {
            None
        }
    }
}

/// Pre-bencode a raw byte string as a bencode string (`<len>:<bytes>`), like
/// `bencodeRawString` in the TS reference. The result is [`Bencodable::Bytes`]
/// (emitted as-is), so it carries its own length prefix.
pub fn bencode_raw_string(bytes: &[u8]) -> Bencodable {
    let mut out = Vec::with_capacity(bytes.len() + 8);
    out.extend_from_string_prefix(bytes.len());
    out.extend_from_slice(bytes);
    Bencodable::Bytes(out)
}

trait ExtVec {
    fn extend_from_string_prefix(&mut self, len: usize);
}

impl ExtVec for Vec<u8> {
    fn extend_from_string_prefix(&mut self, len: usize) {
        self.extend_from_slice(format!("{len}:").as_bytes());
    }
}

pub fn bencode(value: &Bencodable) -> Vec<u8> {
    match value {
        Bencodable::Int(n) => format!("i{n}e").into_bytes(),
        Bencodable::Str(s) => {
            let mut out = Vec::with_capacity(s.len() + 16);
            out.extend_from_string_prefix(s.len());
            out.extend_from_slice(s.as_bytes());
            out
        }
        Bencodable::Bytes(b) => b.clone(),
        Bencodable::List(items) => {
            let mut out = vec![b'l'];
            for item in items {
                out.extend(bencode(item));
            }
            out.push(b'e');
            out
        }
        Bencodable::Dict(entries) => {
            let mut out = vec![b'd'];
            // BEP-3: keys sorted as raw (UTF-8) byte strings, not UTF-16 units.
            let mut sorted: Vec<&(String, Bencodable)> = entries.iter().collect();
            sorted.sort_by(|a, b| compare_utf8(&a.0, &b.0));
            for (k, v) in sorted {
                out.extend(bencode(&Bencodable::Str(k.clone())));
                out.extend(bencode(v));
            }
            out.push(b'e');
            out
        }
    }
}

/// Compare two strings by their UTF-8 byte sequences (bencode key order).
pub fn compare_utf8(a: &str, b: &str) -> Ordering {
    a.as_bytes().cmp(b.as_bytes())
}

// ---------------------------------------------------------------------------
// Decoder (used by tests and by metainfo parsing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BValue>),
    Dict(Vec<(String, BValue)>),
}

impl BValue {
    pub fn as_dict(&self) -> Option<&[(String, BValue)]> {
        match self {
            BValue::Dict(e) => Some(e),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&BValue> {
        self.as_dict()?.iter().find(|e| e.0 == key).map(|e| &e.1)
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            BValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            BValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[BValue]> {
        match self {
            BValue::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }
}

/// Decode one bencode value at `buf[pos..]`, returning the value and the
/// offset just past it.
const MAX_BENCODE_DEPTH: usize = 64;

pub fn bdecode_at(buf: &[u8], pos: usize) -> Result<(BValue, usize), String> {
    bdecode_at_depth(buf, pos, 0)
}

fn bdecode_at_depth(buf: &[u8], pos: usize, depth: usize) -> Result<(BValue, usize), String> {
    if depth > MAX_BENCODE_DEPTH {
        return Err("bencode: maximum nesting depth exceeded".into());
    }
    match buf.get(pos) {
        Some(b'i') => {
            let end = buf[pos..]
                .iter()
                .position(|&c| c == b'e')
                .ok_or_else(|| "bencode: truncated integer")?;
            let s = std::str::from_utf8(&buf[pos + 1..pos + end]).map_err(|_| "bencode: bad integer")?;
            let n: i64 = s.parse().map_err(|_| format!("bencode: bad integer {s}"))?;
            Ok((BValue::Int(n), pos + end + 1))
        }
        Some(b'l') => {
            let mut out = Vec::new();
            let mut i = pos + 1;
            while buf.get(i) != Some(&b'e') {
                let (v, n) = bdecode_at_depth(buf, i, depth + 1)?;
                out.push(v);
                i = n;
            }
            if buf.get(i).is_none() {
                return Err("bencode: truncated list".into());
            }
            Ok((BValue::List(out), i + 1))
        }
        Some(b'd') => {
            let mut out = Vec::new();
            let mut i = pos + 1;
            while buf.get(i) != Some(&b'e') {
                let (k, n) = bdecode_at_depth(buf, i, depth + 1)?;
                let kb = match &k {
                    BValue::Bytes(b) => b.clone(),
                    _ => return Err("bencode: dict key not a string".into()),
                };
                let (v, n2) = bdecode_at_depth(buf, n, depth + 1)?;
                out.push((String::from_utf8_lossy(&kb).into_owned(), v));
                i = n2;
            }
            if buf.get(i).is_none() {
                return Err("bencode: truncated dict".into());
            }
            Ok((BValue::Dict(out), i + 1))
        }
        Some(_) => {
            let colon = buf[pos..]
                .iter()
                .position(|&c| c == b':')
                .ok_or_else(|| "bencode: missing string length colon")?;
            let s = std::str::from_utf8(&buf[pos..pos + colon]).map_err(|_| "bencode: bad string length")?;
            let len: usize = s.parse().map_err(|_| format!("bencode: bad string length {s}"))?;
            let start = pos + colon + 1;
            if start + len > buf.len() {
                return Err("bencode: truncated string".into());
            }
            Ok((BValue::Bytes(buf[start..start + len].to_vec()), start + len))
        }
        None => Err("bencode: unexpected end of input".into()),
    }
}

pub fn bdecode(buf: &[u8]) -> Result<BValue, String> {
    let (v, end) = bdecode_at(buf, 0)?;
    if end != buf.len() {
        return Err("bencode: trailing bytes".into());
    }
    Ok(v)
}

/// Decode and additionally record, for the top-level dict, the exact byte
/// span of each value. Used to compare `info` / `piece layers` bytes against
/// golden fixtures byte-for-byte.
pub fn bdecode_spans(buf: &[u8]) -> Result<(BValue, Vec<(String, (usize, usize))>), String> {
    let (v, _end) = bdecode_at(buf, 0)?;
    let mut spans = Vec::new();
    if let BValue::Dict(entries) = &v {
        // re-walk to capture spans
        let mut i = 1usize;
        let n = entries.len();
        for _ in 0..n {
            let (k, nk) = bdecode_at(buf, i)?;
            let value_start = nk;
            let (val, next) = bdecode_at(buf, nk)?;
            let _ = val;
            let key = match &k {
                BValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            };
            spans.push((key, (value_start, next)));
            i = next;
        }
    }
    Ok((v, spans))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_integers() {
        assert_eq!(bencode(&Bencodable::Int(42)), b"i42e");
        assert_eq!(bencode(&Bencodable::Int(0)), b"i0e");
        assert_eq!(bencode(&Bencodable::Int(-3)), b"i-3e");
    }

    #[test]
    fn encodes_strings_with_length_prefix() {
        assert_eq!(bencode(&Bencodable::Str("spam".into())), b"4:spam");
        assert_eq!(bencode(&Bencodable::Str(String::new())), b"0:");
    }

    #[test]
    fn encodes_lists() {
        assert_eq!(
            bencode(&Bencodable::List(vec![Bencodable::Int(1), Bencodable::Int(2)])),
            b"li1ei2ee"
        );
        assert_eq!(bencode(&Bencodable::List(vec![])), b"le");
    }

    #[test]
    fn encodes_dicts_with_sorted_keys() {
        let d = Bencodable::Dict(vec![
            ("z".into(), Bencodable::Int(1)),
            ("a".into(), Bencodable::Str("x".into())),
        ]);
        assert_eq!(bencode(&d), b"d1:a1:x1:zi1ee");
    }

    #[test]
    fn emits_bytes_raw() {
        assert_eq!(bencode(&Bencodable::Bytes(vec![104, 105])), b"hi");
    }

    #[test]
    fn determinism_regardless_of_insertion_order() {
        let a = Bencodable::Dict(vec![("b".into(), Bencodable::Int(2)), ("a".into(), Bencodable::Int(1))]);
        let b = Bencodable::Dict(vec![("a".into(), Bencodable::Int(1)), ("b".into(), Bencodable::Int(2))]);
        assert_eq!(bencode(&a), bencode(&b));
    }

    #[test]
    fn roundtrips() {
        let d = Bencodable::Dict(vec![
            ("name".into(), Bencodable::Str("x".into())),
            ("piece length".into(), Bencodable::Int(16384)),
        ]);
        let bytes = bencode(&d);
        let v = bdecode(&bytes).unwrap();
        assert_eq!(v.get("name").unwrap().as_str(), Some("x"));
        assert_eq!(v.get("piece length").unwrap().as_int(), Some(16384));
    }
}