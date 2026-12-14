//! Port of packages/core/test/metainfo.test.ts.

use sha1::Digest as _;

use nf_core::bencode::{bdecode, bencode, Bencodable};
use nf_core::metainfo::{build_torrent, compute_info_hash, create_info_dict, create_metainfo, MetainfoFile, MetainfoOptions};

fn opts(files: Vec<MetainfoFile>) -> MetainfoOptions {
    MetainfoOptions {
        name: "test".into(),
        files,
        piece_length: 16384,
        url_list: vec![],
        comment: None,
        created_by: None,
        private: false,
    }
}

fn single_file() -> MetainfoOptions {
    opts(vec![MetainfoFile { path: "a.bin".into(), length: 1000 }])
}

#[test]
fn single_file_info_dict_has_length() {
    let info = create_info_dict(&single_file()).unwrap();
    let bytes = bencode(&info);
    assert_eq!(
        *info.get("length").unwrap() == Bencodable::Int(1000),
        true,
        "single file uses length"
    );
    assert!(info.get("files").is_none(), "no files list for single file");
    // deterministic encoding
    let v = bdecode(&bytes).unwrap();
    assert_eq!(v.get("length").unwrap().as_int(), Some(1000));
    assert_eq!(v.get("piece length").unwrap().as_int(), Some(16384));
    assert_eq!(v.get("name").unwrap().as_str(), Some("test"));
}

#[test]
fn multi_file_info_dict_has_files() {
    let o = opts(vec![
        MetainfoFile { path: "a.bin".into(), length: 1000 },
        MetainfoFile { path: "sub/b.bin".into(), length: 2000 },
    ]);
    let info = create_info_dict(&o).unwrap();
    assert!(info.get("length").is_none());
    let files = info.get("files").unwrap();
    let list = match files {
        Bencodable::List(l) => l,
        _ => panic!("files must be a list"),
    };
    assert_eq!(list.len(), 2);
    let v = bdecode(&bencode(&info)).unwrap();
    assert_eq!(v.get("files").unwrap().as_list().unwrap().len(), 2);
}

#[test]
fn info_hash_is_sha1_of_bencoded_info() {
    let o = single_file();
    let info = create_info_dict(&o).unwrap();
    let expected = hex::encode(sha1::Sha1::digest(bencode(&info).as_slice()));
    let got = compute_info_hash(&o).unwrap();
    assert_eq!(got, expected);
    assert_eq!(got.len(), 40);
}

#[test]
fn infohash_changes_with_length() {
    let a = compute_info_hash(&opts(vec![MetainfoFile { path: "a".into(), length: 1 }])).unwrap();
    let b = compute_info_hash(&opts(vec![MetainfoFile { path: "a".into(), length: 2 }])).unwrap();
    assert_ne!(a, b);
}

#[test]
fn infohash_is_lowercase_hex40() {
    let h = compute_info_hash(&single_file()).unwrap();
    assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(h.len(), 40);
}

#[test]
fn build_torrent_produces_metainfo_and_magnet() {
    let o = single_file();
    let build = build_torrent(&o).unwrap();
    let v = bdecode(&build.metainfo).unwrap();
    assert_eq!(v.get("info").unwrap().get("length").unwrap().as_int(), Some(1000));
    assert!(build.magnet.starts_with("magnet:?xt=urn:btih:"));
    assert!(build.magnet.contains(&build.info_hash_hex));
    assert!(build.magnet.contains("xl=1000"));
}

#[test]
fn url_list_and_private_are_included() {
    let mut o = single_file();
    o.url_list = vec!["http://seed.example/x".into()];
    o.private = true;
    let info = create_info_dict(&o).unwrap();
    let v = bdecode(&bencode(&info)).unwrap();
    assert_eq!(v.get("private").unwrap().as_int(), Some(1));
    assert_eq!(v.get("url-list").unwrap().as_list().unwrap()[0].as_str(), Some("http://seed.example/x"));
}

#[test]
fn empty_files_errors() {
    let o = opts(vec![]);
    assert!(create_info_dict(&o).is_err());
}