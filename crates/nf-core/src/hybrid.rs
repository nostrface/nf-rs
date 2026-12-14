//! BEP-52 hybrid (v1 + v2) torrent creation.
//!
//! Rust parity of `packages/core/src/hybrid.ts`. One pass over each file
//! computes, simultaneously:
//!   - v1 SHA-1 piece hashes (`pieces`), with BEP-47 pad files so every file
//!     starts on a piece boundary;
//!   - the v2 merkle `pieces root` per file and the `piece layers` dict;
//!   - optionally the whole-file SHA-256.
//!
//! The layout mirrors libtorrent 2.x: files ordered by path components (raw
//! byte order, i.e. `file tree` traversal order), a pad file `[".pad","<n>"]`
//! with `attr:"p"` after every unaligned file *including the the last one* in
//! multi-file torrents (unless `pad_last_file=false`), empty files listed
//! without padding and without a `pieces root`, and single-file torrents
//! (one file whose path equals the torrent name) using v1 `length` with no
//! padding.
//!
//! infohash v1 = SHA-1(bencode(info)), v2 = SHA-256(bencode(info)).

use std::io::Read;
use std::path::Path;

use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::bencode::{bencode, bencode_raw_string, Bencodable};
use crate::magnet::{create_magnet, MagnetOptions};
use crate::merkle::{assert_v2_piece_length, MerkleFileHasher};

/// Where a file's bytes come from.
#[derive(Debug)]
pub enum FileSource {
    Bytes(Vec<u8>),
    Path(std::path::PathBuf),
}

#[derive(Debug)]
pub struct HybridFileSource {
    /// POSIX-style relative path inside the torrent (e.g. "sub/a.bin")
    pub path: String,
    /// filesystem path to stream from, or the bytes themselves
    pub source: FileSource,
    /// expected length; checked against the bytes actually read
    pub length: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreationDate {
    /// unix seconds = now
    Now,
    /// omit the `creation date` key
    Omit,
    At(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadStyle {
    /// `[".pad", "<len>"]` (libtorrent default)
    Bare,
    /// `[".pad", "<n>-<len>"]` (PirateFace PACKING_SPEC v1)
    Indexed,
}

#[derive(Debug)]
pub struct HybridTorrentOptions {
    /// torrent name (directory name, or the file name for single-file)
    pub name: String,
    pub files: Vec<HybridFileSource>,
    /// power of two >= 16 KiB
    pub piece_length: usize,
    /// announce + announce-list (one tier per tracker), in order
    pub trackers: Vec<String>,
    /// BEP-19 web seeds (root-level `url-list`, outside the info dict)
    pub url_list: Vec<String>,
    pub comment: Option<String>,
    pub created_by: Option<String>,
    /// default Now
    pub creation_date: CreationDate,
    pub private: bool,
    /// append a BEP-47 pad file after the final unaligned file in multi-file
    /// torrents (default true, libtorrent style)
    pub pad_last_file: bool,
    /// BEP-47 pad path style (default Bare)
    pub pad_style: PadStyle,
    /// force multi-file `info.files` layout even for a 1-file torrent (PirateFace PACKING_SPEC v1)
    pub force_multi_file: bool,
    /// also compute the whole-file SHA-256 for each file (same read pass)
    pub sha256: bool,
}

impl Default for HybridTorrentOptions {
    fn default() -> Self {
        Self {
            name: String::new(),
            files: Vec::new(),
            piece_length: 16384,
            trackers: Vec::new(),
            url_list: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: CreationDate::Now,
            private: false,
            pad_last_file: true,
            pad_style: PadStyle::Bare,
            force_multi_file: false,
            sha256: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HybridFileEntry {
    pub path: String,
    pub length: usize,
    /// v2 pieces root (hex); absent for empty files
    pub pieces_root: Option<String>,
    /// whole-file SHA-256 (hex) when options.sha256 was set
    pub sha256: Option<String>,
}

#[derive(Debug)]
pub struct HybridTorrent {
    pub name: String,
    pub piece_length: usize,
    pub single_file: bool,
    /// v1 infohash, 40 hex
    pub info_hash_v1: String,
    /// v2 infohash, 64 hex (full SHA-256)
    pub info_hash_v2: String,
    /// full bencoded .torrent
    pub torrent: Vec<u8>,
    /// bencoded info dict (what both infohashes are computed over)
    pub info_bytes: Vec<u8>,
    /// real files in torrent order (pad files excluded)
    pub files: Vec<HybridFileEntry>,
    pub total_length: usize,
    /// magnet with both xt topics, trackers, web seeds and xl
    pub magnet: String,
}

/// BEP-47 pad needed after a file of `length` bytes.
pub fn pad_length(length: usize, piece_length: usize) -> usize {
    let r = length % piece_length;
    if r == 0 { 0 } else { piece_length - r }
}

fn compare_bytes(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.cmp(b)
}

/// Order two torrent paths like a BEP-52 `file tree` traversal: component by
/// component, each compared as raw UTF-8 bytes.
pub fn compare_torrent_paths(a: &str, b: &str) -> std::cmp::Ordering {
    let ca: Vec<&str> = a.split('/').collect();
    let cb: Vec<&str> = b.split('/').collect();
    let n = ca.len().min(cb.len());
    for i in 0..n {
        let d = compare_bytes(ca[i].as_bytes(), cb[i].as_bytes());
        if d != std::cmp::Ordering::Equal {
            return d;
        }
    }
    ca.len().cmp(&cb.len())
}

fn validate_path(p: &str) -> Result<Vec<&str>, String> {
    let parts: Vec<&str> = p.split('/').collect();
    if p.is_empty() || parts.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        return Err(format!("hybrid torrent: invalid file path \"{p}\""));
    }
    Ok(parts)
}

fn read_source(source: &FileSource) -> Result<Vec<u8>, String> {
    match source {
        FileSource::Bytes(b) => Ok(b.clone()),
        FileSource::Path(p) => {
            let mut f = std::fs::File::open(p).map_err(|e| format!("hybrid torrent: cannot read {}: {e}", p.display()))?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).map_err(|e| format!("hybrid torrent: read error: {e}"))?;
            Ok(buf)
        }
    }
}

/// Encode a dict whose keys are raw bytes (BEP-52 `piece layers`).
fn bencode_binary_key_dict(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<&(Vec<u8>, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|x, y| compare_bytes(&x.0, &y.0));
    let mut out = vec![b'd'];
    for (k, v) in sorted {
        out.extend(bencode(&bencode_raw_string(k)));
        out.extend(bencode(&bencode_raw_string(v)));
    }
    out.push(b'e');
    out
}

/// Build a hybrid v1+v2 torrent, streaming every file once.
pub fn create_hybrid_torrent(options: &HybridTorrentOptions) -> Result<HybridTorrent, String> {
    let name = options.name.as_str();
    let piece_length = options.piece_length;
    assert_v2_piece_length(piece_length)?;
    if name.is_empty() || name.contains('/') {
        return Err(format!("hybrid torrent: invalid name \"{name}\""));
    }
    if options.files.is_empty() {
        return Err("hybrid torrent: at least one file is required".into());
    }
    let mut seen: Vec<String> = Vec::new();
    for f in &options.files {
        validate_path(&f.path)?;
        if seen.iter().any(|p| p == &f.path) {
            return Err(format!("hybrid torrent: duplicate path \"{}\"", f.path));
        }
        seen.push(f.path.clone());
    }
    for f in &options.files {
        // a path can't be both a file and a directory
        if seen.iter().any(|o| o.starts_with(&format!("{}/", f.path))) {
            return Err(format!("hybrid torrent: \"{}\" is both a file and a directory", f.path));
        }
    }
    let single_file = !options.force_multi_file && options.files.len() == 1 && options.files[0].path == name;
    let mut files: Vec<&HybridFileSource> = options.files.iter().collect();
    files.sort_by(|a, b| compare_torrent_paths(&a.path, &b.path));

    let mut v1_pieces: Vec<Vec<u8>> = Vec::new();
    let mut v1 = Sha1::new();
    let mut v1_fill = 0usize;
    let zero_chunk = vec![0u8; piece_length.min(1 << 20)];

    let mut entries: Vec<HybridFileEntry> = Vec::new();
    let mut piece_layers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut v1_files: Vec<Bencodable> = Vec::new();
    let mut file_tree = Bencodable::Dict(Vec::new());
    let mut pad_index: usize = 0;

    for (idx, f) in files.iter().enumerate() {
        let is_last = idx == files.len() - 1;
        let data = read_source(&f.source)?;
        // v1 sha1 over the piece boundaries
        let mut off = 0;
        while off < data.len() {
            let n = (piece_length - v1_fill).min(data.len() - off);
            v1.update(&data[off..off + n]);
            v1_fill += n;
            off += n;
            if v1_fill == piece_length {
                v1_pieces.push(v1.finalize().to_vec());
                v1 = Sha1::new();
                v1_fill = 0;
            }
        }

        let mut merkle = MerkleFileHasher::new(piece_length).unwrap();
        let mut sha = if options.sha256 { Some(Sha256::new()) } else { None };
        merkle.update(&data);
        if let Some(h) = sha.as_mut() {
            h.update(&data);
        }
        let d = merkle.digest();
        let dlen = d.length;
        if let Some(expected) = f.length {
            if expected != dlen {
                return Err(format!(
                    "hybrid torrent: \"{}\" is {dlen} bytes, expected {expected} (changed while hashing?)",
                    f.path
                ));
            }
        }
        let pad = if single_file || (is_last && !options.pad_last_file) {
            0
        } else {
            pad_length(dlen, piece_length)
        };
        // v1 view: pad with zeros to the next piece boundary
        let mut left = pad;
        while left > 0 {
            let n = left.min(zero_chunk.len());
            v1.update(&zero_chunk[..n]);
            v1_fill += n;
            left -= n;
            if v1_fill == piece_length {
                v1_pieces.push(v1.finalize().to_vec());
                v1 = Sha1::new();
                v1_fill = 0;
            }
        }

        entries.push(HybridFileEntry {
            path: f.path.clone(),
            length: dlen,
            pieces_root: d.pieces_root.as_ref().map(hex::encode),
            sha256: sha.map(|h| hex::encode(h.finalize())),
        });
        if let (Some(root), Some(layer)) = (&d.pieces_root, &d.piece_layer) {
            piece_layers.push((root.clone(), layer.clone()));
        }

        // v2 file tree leaf
        let mut leaf = Bencodable::Dict(Vec::new());
        leaf.set("length", Bencodable::Int(dlen as i64));
        if let Some(root) = &d.pieces_root {
            leaf.set("pieces root", bencode_raw_string(root));
        }
        let parts: Vec<&str> = if single_file { vec![name] } else { f.path.split('/').collect() };
        // walk/create the tree; Bencodable::Dict is insertion ordered
        {
            let mut node: &mut Bencodable = &mut file_tree;
            for part in &parts {
                let has_child = if let Bencodable::Dict(entries) = node {
                    entries.iter().position(|e| e.0 == *part)
                } else {
                    None
                };
                match has_child {
                    Some(pos) => {
                        if let Bencodable::Dict(entries) = node {
                            if !matches!(entries[pos].1, Bencodable::Dict(_)) {
                                entries[pos].1 = Bencodable::Dict(Vec::new());
                            }
                        }
                        if let Bencodable::Dict(entries) = node {
                            node = &mut entries[pos].1;
                        }
                    }
                    None => {
                        if let Bencodable::Dict(entries) = node {
                            entries.push((part.to_string(), Bencodable::Dict(Vec::new())));
                            let pos = entries.len() - 1;
                            node = &mut entries[pos].1;
                        }
                    }
                }
            }
            if let Bencodable::Dict(entries) = node {
                entries.push((String::new(), leaf));
            }
        }

        // v1 files list (+ BEP-47 pad entry)
        if !single_file {
            let mut vf = Bencodable::Dict(Vec::new());
            vf.set("length", Bencodable::Int(dlen as i64));
            vf.set(
                "path",
                Bencodable::List(f.path.split('/').map(|p| Bencodable::Str(p.to_string())).collect()),
            );
            v1_files.push(vf);
            if pad > 0 {
                pad_index += 1;
                let pad_name = match options.pad_style {
                    PadStyle::Bare => pad.to_string(),
                    PadStyle::Indexed => format!("{pad_index}-{pad}"),
                };
                let mut pf = Bencodable::Dict(Vec::new());
                pf.set("attr", Bencodable::Str("p".into()));
                pf.set("length", Bencodable::Int(pad as i64));
                pf.set(
                    "path",
                    Bencodable::List(vec![Bencodable::Str(".pad".into()), Bencodable::Str(pad_name)]),
                );
                v1_files.push(pf);
            }
        }
    }
    if v1_fill > 0 {
        v1_pieces.push(v1.finalize().to_vec());
    }

    let total_length: usize = entries.iter().map(|e| e.length).sum();
    let mut info = Bencodable::Dict(Vec::new());
    info.set("file tree", file_tree);
    if single_file {
        info.set("length", Bencodable::Int(entries[0].length as i64));
    } else {
        info.set("files", Bencodable::List(v1_files));
    }
    info.set("meta version", Bencodable::Int(2));
    info.set("name", Bencodable::Str(name.to_string()));
    info.set("piece length", Bencodable::Int(piece_length as i64));
    let mut pieces_concat = Vec::new();
    for p in &v1_pieces {
        pieces_concat.extend_from_slice(p);
    }
    info.set("pieces", bencode_raw_string(&pieces_concat));
    if options.private {
        info.set("private", Bencodable::Int(1));
    }
    let info_bytes = bencode(&info);
    let info_hash_v1 = hex::encode(Sha1::digest(info_bytes.as_slice()));
    let info_hash_v2 = hex::encode(Sha256::digest(info_bytes.as_slice()));

    let mut root = Bencodable::Dict(Vec::new());
    if !options.trackers.is_empty() {
        root.set("announce", Bencodable::Str(options.trackers[0].clone()));
        root.set(
            "announce-list",
            Bencodable::List(
                options
                    .trackers
                    .iter()
                    .map(|t| Bencodable::List(vec![Bencodable::Str(t.clone())]))
                    .collect(),
            ),
        );
    }
    if let Some(c) = &options.comment {
        root.set("comment", Bencodable::Str(c.clone()));
    }
    if let Some(cb) = &options.created_by {
        root.set("created by", Bencodable::Str(cb.clone()));
    }
    match options.creation_date {
        CreationDate::Now => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            root.set("creation date", Bencodable::Int(now));
        }
        CreationDate::Omit => {}
        CreationDate::At(t) => root.set("creation date", Bencodable::Int(t)),
    }
    // Raw bencoded info-dict bytes, emitted as-is (reference: root.set("info", infoBytes)).
    // bencode_raw_string would prepend "<len>:" and store info as a byte string.
    root.set("info", Bencodable::Bytes(info_bytes.clone()));
    root.set("piece layers", Bencodable::Bytes(bencode_binary_key_dict(&piece_layers)));
    if !options.url_list.is_empty() {
        root.set(
            "url-list",
            Bencodable::List(options.url_list.iter().map(|u| Bencodable::Str(u.clone())).collect()),
        );
    }
    let torrent = bencode(&root);

    let magnet = create_magnet(&MagnetOptions {
        info_hash_hex: Some(info_hash_v1.clone()),
        info_hash_v2_hex: Some(info_hash_v2.clone()),
        name: Some(name.to_string()),
        trackers: options.trackers.clone(),
        web_seeds: options.url_list.clone(),
        length: Some(total_length as u64),
    })
    .map_err(|e| e)?;

    Ok(HybridTorrent {
        name: name.to_string(),
        piece_length,
        single_file,
        info_hash_v1,
        info_hash_v2,
        torrent,
        info_bytes,
        files: entries,
        total_length,
        magnet,
    })
}

/// Heuristic piece length for v2/hybrid: aim for ~1500–3000 pieces, clamped
/// to [16 KiB, 16 MiB], always a power of two.
pub fn suggest_piece_length(total_bytes: usize) -> usize {
    let mut pl = 16 * 1024usize;
    while pl < 16 * 1024 * 1024 && total_bytes / pl > 2000 {
        pl *= 2;
    }
    pl
}

/// PirateFace PACKING_SPEC v1 piece length ladder: [256 KiB, 64 MiB] <= 2000 pieces.
pub fn pirate_face_piece_length(total_bytes: u64) -> usize {
    let mut pl: u64 = 256 * 1024;
    let max_pl: u64 = 64 * 1024 * 1024;
    while pl < max_pl && total_bytes / pl > 2000 {
        pl *= 2;
    }
    pl as usize
}

/// Convenience: read a file from disk (re-exported for callers).
pub fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}