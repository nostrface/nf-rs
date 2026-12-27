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

fn is_valid_torrent_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.bytes().any(|b| b == 0)
}

fn validate_path(p: &str) -> Result<Vec<&str>, String> {
    if p.is_empty() || p.contains('\\') || p.contains(':') || p.bytes().any(|b| b == 0) {
        return Err(format!("hybrid torrent: invalid file path \"{p}\""));
    }
    let parts: Vec<&str> = p.split('/').collect();
    if parts.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        return Err(format!("hybrid torrent: invalid file path \"{p}\""));
    }
    Ok(parts)
}

const STREAM_BUF_BYTES: usize = 1 << 20; // 1 MiB constant streaming buffer

fn stream_source(
    source: &FileSource,
    buf: &mut [u8],
    on_chunk: &mut impl FnMut(&[u8]),
) -> Result<(), String> {
    match source {
        FileSource::Bytes(b) => {
            if !b.is_empty() {
                on_chunk(b);
            }
            Ok(())
        }
        FileSource::Path(p) => {
            let mut f = std::fs::File::open(p)
                .map_err(|e| format!("hybrid torrent: cannot read {}: {e}", p.display()))?;
            loop {
                let n = f
                    .read(buf)
                    .map_err(|e| format!("hybrid torrent: read error: {e}"))?;
                if n == 0 {
                    break;
                }
                on_chunk(&buf[..n]);
            }
            Ok(())
        }
    }
}

/// Pre-hashed per-file digests and v1 piece hashes for a fixed `piece_length`.
/// Allows assembling `.torrent` files for multiple `(name, pad_last, pad_style,
/// force_multi_file)` variants with zero additional disk I/O.
#[derive(Debug, Clone)]
pub struct HashedHybridFiles {
    pub piece_length: usize,
    pub entries: Vec<HybridFileEntry>,
    pub piece_layers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Flat 20-byte SHA-1 piece hashes when the last file is zero-padded to a piece boundary.
    pub v1_pieces_padded: Vec<u8>,
    /// Flat 20-byte SHA-1 piece hashes when the last file is NOT zero-padded (single-file or pad_last_file=false).
    pub v1_pieces_unpadded: Vec<u8>,
    pub total_length: usize,
}

/// Stream every file once (1 MiB constant buffer) to compute v1 SHA-1 pieces
/// (both padded-last and unpadded-last variants), BEP-52 v2 Merkle piece roots
/// and layers, and optionally whole-file SHA-256 digests.
pub fn hash_hybrid_files(
    input_files: &[HybridFileSource],
    piece_length: usize,
    compute_sha256: bool,
) -> Result<HashedHybridFiles, String> {
    assert_v2_piece_length(piece_length)?;
    if input_files.is_empty() {
        return Err("hybrid torrent: at least one file is required".into());
    }
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(input_files.len());
    let mut dirs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for f in input_files {
        validate_path(&f.path)?;
        if !seen.insert(f.path.as_str()) {
            return Err(format!("hybrid torrent: duplicate path \"{}\"", f.path));
        }
        for (slash_idx, _) in f.path.match_indices('/') {
            dirs.insert(&f.path[..slash_idx]);
        }
    }
    for f in input_files {
        // a path can't be both a file and a directory
        if dirs.contains(f.path.as_str()) {
            return Err(format!(
                "hybrid torrent: \"{}\" is both a file and a directory",
                f.path
            ));
        }
    }

    let mut files: Vec<&HybridFileSource> = input_files.iter().collect();
    files.sort_by(|a, b| compare_torrent_paths(&a.path, &b.path));

    let mut read_buf = vec![0u8; STREAM_BUF_BYTES];
    let zero_chunk = vec![0u8; piece_length.min(STREAM_BUF_BYTES)];

    let mut v1_pieces_padded: Vec<u8> = Vec::new();
    let mut v1_pieces_unpadded: Vec<u8> = Vec::new();
    let mut v1 = Sha1::new();
    let mut v1_fill = 0usize;

    let mut entries: Vec<HybridFileEntry> = Vec::with_capacity(files.len());
    let mut piece_layers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for (idx, f) in files.iter().enumerate() {
        let is_last = idx == files.len() - 1;
        let mut merkle = MerkleFileHasher::new(piece_length)?;
        let mut sha = if compute_sha256 { Some(Sha256::new()) } else { None };

        stream_source(&f.source, &mut read_buf, &mut |chunk| {
            // v1 SHA-1 over piece boundaries
            let mut off = 0;
            while off < chunk.len() {
                let n = (piece_length - v1_fill).min(chunk.len() - off);
                v1.update(&chunk[off..off + n]);
                v1_fill += n;
                off += n;
                if v1_fill == piece_length {
                    let digest = v1.finalize_reset();
                    v1_pieces_padded.extend_from_slice(&digest);
                    v1_pieces_unpadded.extend_from_slice(&digest);
                    v1_fill = 0;
                }
            }
            merkle.update(chunk);
            if let Some(h) = sha.as_mut() {
                h.update(chunk);
            }
        })?;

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

        let pad = pad_length(dlen, piece_length);
        if is_last {
            // Unpadded tail (used by single-file or pad_last_file=false)
            if v1_fill > 0 {
                let unpadded_digest = v1.clone().finalize();
                v1_pieces_unpadded.extend_from_slice(&unpadded_digest);
            }
            // Padded tail (used by multi-file with pad_last_file=true)
            let mut left = pad;
            while left > 0 {
                let n = left.min(zero_chunk.len());
                v1.update(&zero_chunk[..n]);
                v1_fill += n;
                left -= n;
                if v1_fill == piece_length {
                    v1_pieces_padded.extend_from_slice(&v1.finalize());
                    v1 = Sha1::new();
                    v1_fill = 0;
                }
            }
            if v1_fill > 0 {
                v1_pieces_padded.extend_from_slice(&v1.finalize());
                v1 = Sha1::new();
                v1_fill = 0;
            }
        } else {
            // Non-last files in multi-file torrents are always BEP-47 padded to the next piece boundary.
            let mut left = pad;
            while left > 0 {
                let n = left.min(zero_chunk.len());
                v1.update(&zero_chunk[..n]);
                v1_fill += n;
                left -= n;
                if v1_fill == piece_length {
                    let digest = v1.finalize_reset();
                    v1_pieces_padded.extend_from_slice(&digest);
                    v1_pieces_unpadded.extend_from_slice(&digest);
                    v1_fill = 0;
                }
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
    }

    let total_length: usize = entries.iter().map(|e| e.length).sum();
    Ok(HashedHybridFiles {
        piece_length,
        entries,
        piece_layers,
        v1_pieces_padded,
        v1_pieces_unpadded,
        total_length,
    })
}

/// Assemble a bencoded hybrid torrent from already-hashed files with zero disk I/O.
#[allow(clippy::too_many_arguments)]
pub fn assemble_hybrid_torrent(
    hashed: &HashedHybridFiles,
    name: &str,
    pad_last_file: bool,
    pad_style: PadStyle,
    force_multi_file: bool,
    trackers: &[String],
    url_list: &[String],
    comment: Option<&str>,
    created_by: Option<&str>,
    creation_date: CreationDate,
    private: bool,
) -> Result<HybridTorrent, String> {
    if !is_valid_torrent_name(name) {
        return Err(format!("hybrid torrent: invalid name \"{name}\""));
    }
    if hashed.entries.is_empty() {
        return Err("hybrid torrent: at least one file is required".into());
    }
    let piece_length = hashed.piece_length;
    let single_file =
        !force_multi_file && hashed.entries.len() == 1 && hashed.entries[0].path == name;
    let force_multi_single = force_multi_file && hashed.entries.len() == 1;

    let mut v1_files: Vec<Bencodable> = Vec::new();
    let mut file_tree = Bencodable::Dict(Vec::new());
    let mut pad_index: usize = 0;

    for (idx, entry) in hashed.entries.iter().enumerate() {
        let is_last = idx == hashed.entries.len() - 1;
        let dlen = entry.length;
        let pad = if single_file || force_multi_single || (is_last && !pad_last_file) {
            0
        } else {
            pad_length(dlen, piece_length)
        };

        // v2 file tree leaf
        let mut leaf = Bencodable::Dict(Vec::new());
        leaf.set("length", Bencodable::Int(dlen as i64));
        if let Some(root_hex) = &entry.pieces_root {
            let root = hex::decode(root_hex)
                .map_err(|e| format!("hybrid torrent: invalid pieces_root hex: {e}"))?;
            leaf.set("pieces root", bencode_raw_string(&root));
        }
        let parts: Vec<&str> = if single_file {
            vec![name]
        } else {
            entry.path.split('/').collect()
        };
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
                Bencodable::List(entry.path.split('/').map(|p| Bencodable::Str(p.to_string())).collect()),
            );
            v1_files.push(vf);
            if pad > 0 {
                pad_index += 1;
                let pad_name = match pad_style {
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

    let pieces_concat: &[u8] = if single_file || force_multi_single || !pad_last_file {
        &hashed.v1_pieces_unpadded
    } else {
        &hashed.v1_pieces_padded
    };

    let mut info = Bencodable::Dict(Vec::new());
    info.set("file tree", file_tree);
    if single_file {
        info.set("length", Bencodable::Int(hashed.entries[0].length as i64));
    } else {
        info.set("files", Bencodable::List(v1_files));
    }
    info.set("meta version", Bencodable::Int(2));
    info.set("name", Bencodable::Str(name.to_string()));
    info.set("piece length", Bencodable::Int(piece_length as i64));
    info.set("pieces", bencode_raw_string(pieces_concat));
    if private {
        info.set("private", Bencodable::Int(1));
    }
    let info_bytes = bencode(&info);
    let info_hash_v1 = hex::encode(Sha1::digest(info_bytes.as_slice()));
    let info_hash_v2 = hex::encode(Sha256::digest(info_bytes.as_slice()));

    let mut root = Bencodable::Dict(Vec::new());
    if !trackers.is_empty() {
        root.set("announce", Bencodable::Str(trackers[0].clone()));
        root.set(
            "announce-list",
            Bencodable::List(
                trackers
                    .iter()
                    .map(|t| Bencodable::List(vec![Bencodable::Str(t.clone())]))
                    .collect(),
            ),
        );
    }
    if let Some(c) = comment {
        root.set("comment", Bencodable::Str(c.to_string()));
    }
    if let Some(cb) = created_by {
        root.set("created by", Bencodable::Str(cb.to_string()));
    }
    match creation_date {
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
    root.set("info", Bencodable::Bytes(info_bytes.clone()));
    root.set("piece layers", Bencodable::Bytes(bencode_binary_key_dict(&hashed.piece_layers)));
    if !url_list.is_empty() {
        root.set(
            "url-list",
            Bencodable::List(url_list.iter().map(|u| Bencodable::Str(u.clone())).collect()),
        );
    }
    let torrent = bencode(&root);

    let magnet = create_magnet(&MagnetOptions {
        info_hash_hex: Some(info_hash_v1.clone()),
        info_hash_v2_hex: Some(info_hash_v2.clone()),
        name: Some(name.to_string()),
        trackers: trackers.to_vec(),
        web_seeds: url_list.to_vec(),
        length: Some(hashed.total_length as u64),
    })?;

    Ok(HybridTorrent {
        name: name.to_string(),
        piece_length,
        single_file,
        info_hash_v1,
        info_hash_v2,
        torrent,
        info_bytes,
        files: hashed.entries.clone(),
        total_length: hashed.total_length,
        magnet,
    })
}

/// Encode a dict whose keys are raw bytes (BEP-52 `piece layers`), deduplicating
/// identical `pieces_root` keys when two multi-piece files have identical contents.
fn bencode_binary_key_dict(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<&(Vec<u8>, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|x, y| compare_bytes(&x.0, &y.0));
    let mut out = vec![b'd'];
    let mut prev_key: Option<&[u8]> = None;
    for (k, v) in sorted {
        if prev_key == Some(k.as_slice()) {
            continue;
        }
        prev_key = Some(k.as_slice());
        out.extend(bencode(&bencode_raw_string(k)));
        out.extend(bencode(&bencode_raw_string(v)));
    }
    out.push(b'e');
    out
}

/// Build a hybrid v1+v2 torrent, streaming every file once (1 MiB constant buffer).
pub fn create_hybrid_torrent(options: &HybridTorrentOptions) -> Result<HybridTorrent, String> {
    let name = options.name.as_str();
    if !is_valid_torrent_name(name) {
        return Err(format!("hybrid torrent: invalid name \"{name}\""));
    }
    let hashed = hash_hybrid_files(&options.files, options.piece_length, options.sha256)?;
    assemble_hybrid_torrent(
        &hashed,
        name,
        options.pad_last_file,
        options.pad_style,
        options.force_multi_file,
        &options.trackers,
        &options.url_list,
        options.comment.as_deref(),
        options.created_by.as_deref(),
        options.creation_date,
        options.private,
    )
}

/// Heuristic piece length for v2/hybrid: aim for ~1500–3000 pieces, clamped
/// to [16 KiB, 16 MiB], always a power of two.
pub fn suggest_piece_length(total_bytes: usize) -> usize {
    let total = total_bytes as u128;
    let mut pl: u128 = 16 * 1024;
    while pl < 16 * 1024 * 1024 && total > 2000 * pl {
        pl *= 2;
    }
    pl as usize
}

/// PirateFace / Packing Standard v1.1 / OAP v0.6 §6 piece length ladder:
/// exact integer comparisons (`total_bytes > 2000 * pl`, `total_bytes > 57_000 * pl`).
pub fn pirate_face_piece_length(total_bytes: u64) -> usize {
    let total = total_bytes as u128;
    let mut pl: u128 = 256 * 1024;
    let max_pl: u128 = 64 * 1024 * 1024;
    while pl < max_pl && total > 2000 * pl {
        pl *= 2;
    }
    while pl < 256 * 1024 * 1024 && total > 57_000 * pl {
        pl *= 2;
    }
    pl as usize
}

/// Convenience: read a file from disk (re-exported for callers).
pub fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_file(path: &str, bytes: &[u8]) -> HybridFileSource {
        HybridFileSource {
            path: path.to_string(),
            source: FileSource::Bytes(bytes.to_vec()),
            length: Some(bytes.len()),
        }
    }

    #[test]
    fn hash_hybrid_files_rejects_duplicates_and_file_dir_conflicts() {
        let dup = vec![mem_file("a/b.bin", b"1"), mem_file("a/b.bin", b"2")];
        let err = hash_hybrid_files(&dup, 16 * 1024, false).unwrap_err();
        assert!(err.contains("duplicate path"), "{err}");

        let conflict_fwd = vec![mem_file("dir/sub", b"1"), mem_file("dir/sub/file.bin", b"2")];
        let err = hash_hybrid_files(&conflict_fwd, 16 * 1024, false).unwrap_err();
        assert!(err.contains("is both a file and a directory"), "{err}");

        let conflict_rev = vec![mem_file("dir/sub/file.bin", b"2"), mem_file("dir/sub", b"1")];
        let err = hash_hybrid_files(&conflict_rev, 16 * 1024, false).unwrap_err();
        assert!(err.contains("is both a file and a directory"), "{err}");
    }

    #[test]
    fn hash_hybrid_files_linear_path_validation_scales() {
        // 5,000 distinct nested files would take tens of millions of O(N^2) prefix allocations
        // previously; with HashSet<&str> validation it completes well under a second.
        let files: Vec<HybridFileSource> = (0..5_000)
            .map(|i| mem_file(&format!("shards/bucket_{}/part_{i:05}.bin", i / 100), b"x"))
            .collect();
        let hashed = hash_hybrid_files(&files, 16 * 1024, false).expect("5k files hash cleanly");
        assert_eq!(hashed.entries.len(), 5_000);
    }
}