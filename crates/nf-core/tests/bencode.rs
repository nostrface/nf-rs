//! Port of packages/core/test/bencode.test.ts.

use nf_core::bencode::{bdecode, bencode, Bencodable};

fn enc(v: Bencodable) -> Vec<u8> {
    bencode(&v)
}

#[test]
fn encodes_integers() {
    assert_eq!(enc(Bencodable::Int(42)), b"i42e");
    assert_eq!(enc(Bencodable::Int(0)), b"i0e");
    assert_eq!(enc(Bencodable::Int(-3)), b"i-3e");
}

#[test]
fn encodes_strings_with_length_prefix() {
    assert_eq!(enc(Bencodable::Str("spam".into())), b"4:spam");
    assert_eq!(enc(Bencodable::Str(String::new())), b"0:");
    assert_eq!(enc(Bencodable::Str("hello".into())), b"5:hello");
}

#[test]
fn encodes_lists() {
    assert_eq!(enc(Bencodable::List(vec![Bencodable::Int(1), Bencodable::Int(2)])), b"li1ei2ee");
    assert_eq!(enc(Bencodable::List(vec![])), b"le");
    assert_eq!(
        enc(Bencodable::List(vec![
            Bencodable::Str("a".into()),
            Bencodable::List(vec![Bencodable::Int(1)]),
            Bencodable::Int(3),
        ])),
        b"l1:ali1eei3ee"
    );
}

#[test]
fn encodes_dicts_with_sorted_keys() {
    let d = Bencodable::Dict(vec![
        ("z".into(), Bencodable::Int(1)),
        ("a".into(), Bencodable::Str("x".into())),
    ]);
    assert_eq!(enc(d), b"d1:a1:x1:zi1ee");

    let nested = Bencodable::Dict(vec![(
        "outer".into(),
        Bencodable::Dict(vec![
            ("b".into(), Bencodable::Int(2)),
            ("a".into(), Bencodable::Int(1)),
        ]),
    )]);
    assert_eq!(enc(nested), b"d5:outerd1:ai1e1:bi2eee");
}

#[test]
fn emits_bytes_raw() {
    assert_eq!(enc(Bencodable::Bytes(vec![104, 105])), b"hi");
    assert_eq!(enc(Bencodable::Bytes(vec![])), b"");
}

#[test]
fn determinism_regardless_of_insertion_order() {
    let a = Bencodable::Dict(vec![
        ("b".into(), Bencodable::Int(2)),
        ("a".into(), Bencodable::Int(1)),
        ("c".into(), Bencodable::Int(3)),
    ]);
    let b = Bencodable::Dict(vec![
        ("c".into(), Bencodable::Int(3)),
        ("a".into(), Bencodable::Int(1)),
        ("b".into(), Bencodable::Int(2)),
    ]);
    assert_eq!(enc(a), enc(b));
}

#[test]
fn roundtrips() {
    let d = Bencodable::Dict(vec![
        ("name".into(), Bencodable::Str("x".into())),
        ("piece length".into(), Bencodable::Int(16384)),
        ("files".into(), Bencodable::List(vec![Bencodable::Dict(vec![
            ("length".into(), Bencodable::Int(5)),
            ("path".into(), Bencodable::List(vec![Bencodable::Str("a".into()), Bencodable::Str("b.txt".into())])),
        ])])),
    ]);
    let bytes = enc(d);
    let v = bdecode(&bytes).unwrap();
    assert_eq!(v.get("name").unwrap().as_str(), Some("x"));
    assert_eq!(v.get("piece length").unwrap().as_int(), Some(16384));
    let files = v.get("files").unwrap().as_list().unwrap();
    assert_eq!(files[0].get("length").unwrap().as_int(), Some(5));
    assert_eq!(
        files[0].get("path").unwrap().as_list().unwrap(),
        &vec![
            nf_core::bencode::BValue::Bytes(b"a".to_vec()),
            nf_core::bencode::BValue::Bytes(b"b.txt".to_vec())
        ]
    );
}

#[test]
fn rejects_truncated() {
    assert!(bdecode(b"d3:abce").is_err());
    assert!(bdecode(b"5:ab").is_err());
    assert!(bdecode(b"i999").is_err());
}