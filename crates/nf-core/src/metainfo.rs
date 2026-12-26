//! BEP-3 metainfo (.torrent) creation, v1 infohash (SHA-1 of the bencoded
//! info dict) and magnet URI build, plus BEP-19 web seeds (`url-list`).
//!
//! Rust parity of `packages/core/src/metainfo.ts`.

use sha1::{Digest, Sha1};

use crate::bencode::{bencode, bencode_raw_string, Bencodable};
use crate::magnet::{create_magnet, MagnetOptions};

#[derive(Debug)]
pub struct MetainfoFile {
    /// POSIX-style relative path inside the torrent
    pub path: String,
    pub length: usize,
}

#[derive(Debug)]
pub struct MetainfoOptions {
    pub name: String,
    pub files: Vec<MetainfoFile>,
    pub piece_length: i64,
    /// BEP-19 web seed URLs
    pub url_list: Vec<String>,
    pub comment: Option<String>,
    pub created_by: Option<String>,
    pub private: bool,
}

/// Build the `info` dictionary. Key order is irrelevant (bencode sorts), but
/// the encoder sorts deterministically so the infohash is reproducible.
pub fn create_info_dict(options: &MetainfoOptions) -> Result<Bencodable, String> {
    if options.files.is_empty() {
        return Err("metainfo: at least one file is required".into());
    }
    let mut info = Bencodable::Dict(Vec::new());
    if options.files.len() == 1 {
        // single-file torrent: `length` instead of `files`
        info.set("length", Bencodable::Int(options.files[0].length as i64));
    } else {
        let files = options
            .files
            .iter()
            .map(|f| {
                let mut d = Bencodable::Dict(Vec::new());
                d.set(
                    "path",
                    Bencodable::List(f.path.split('/').map(|p| Bencodable::Str(p.to_string())).collect()),
                );
                d.set("length", Bencodable::Int(f.length as i64));
                d
            })
            .collect();
        info.set("files", Bencodable::List(files));
    }
    info.set("name", Bencodable::Str(options.name.clone()));
    info.set("piece length", Bencodable::Int(options.piece_length));
    if !options.url_list.is_empty() {
        info.set(
            "url-list",
            Bencodable::List(options.url_list.iter().map(|u| Bencodable::Str(u.clone())).collect()),
        );
    }
    if options.private {
        info.set("private", Bencodable::Int(1));
    }
    // `pieces` must be present for a complete info dict; placeholder bytes are
    // fine for hashing (real piece hashes are filled in by the seeder tool).
    info.set("pieces", bencode_raw_string(&vec![0u8; 20]));
    Ok(info)
}

/// Full .torrent file content (bencoded metainfo).
pub fn create_metainfo(options: &MetainfoOptions) -> Result<Vec<u8>, String> {
    let mut root = Bencodable::Dict(Vec::new());
    root.set("info", create_info_dict(options)?);
    if !options.url_list.is_empty() {
        root.set(
            "url-list",
            Bencodable::List(options.url_list.iter().map(|u| Bencodable::Str(u.clone())).collect()),
        );
    }
    if let Some(c) = &options.comment {
        root.set("comment", Bencodable::Str(c.clone()));
    }
    if let Some(cb) = &options.created_by {
        root.set("created by", Bencodable::Str(cb.clone()));
    }
    Ok(bencode(&root))
}

/// v1 infohash: SHA-1 over the the bencoded info dict, lowercase hex.
pub fn compute_info_hash(options: &MetainfoOptions) -> Result<String, String> {
    let info = create_info_dict(options)?;
    Ok(hex::encode(Sha1::digest(bencode(&info).as_slice())))
}

/// Convenience: build metainfo + infohash + magnet in one shot.
pub fn build_torrent(options: &MetainfoOptions) -> Result<TorrentBuild, String> {
    let metainfo = create_metainfo(options)?;
    let info_hash_hex = compute_info_hash(options)?;
    let length = if options.files.len() == 1 {
        options.files[0].length as u64
    } else {
        options.files.iter().map(|f| f.length as u64).sum()
    };
    let magnet = create_magnet(&MagnetOptions {
        info_hash_hex: Some(info_hash_hex.clone()),
        name: Some(options.name.clone()),
        web_seeds: options.url_list.clone(),
        length: Some(length),
        ..Default::default()
    })?;
    Ok(TorrentBuild {
        metainfo,
        info_hash_hex,
        magnet,
    })
}

#[derive(Debug)]
pub struct TorrentBuild {
    pub metainfo: Vec<u8>,
    pub info_hash_hex: String,
    pub magnet: String,
}