//! Integrity of the normative fixture `crates/capiba-stoch/vectors.kv`.

use std::fs;
use std::path::PathBuf;

use capiba_stoch::core::{
    VECTORS_BYTES, VECTORS_DATA_ROWS, VECTORS_FILE, vectors_hash, vectors_hash_hex,
};

/// The digest of `vectors.kv`.
const EXPECTED_DIGEST: &str = "ec0ebb3b4f67ad5cd812df212ac15bdda7351e2698b8cf57b60eaced87148d40";

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_fixture_is_the_file_the_crate_ships_byte_for_byte() {
    let on_disk = manifest_dir().join(VECTORS_FILE);
    let expected = fs::read(&on_disk)
        .unwrap_or_else(|error| panic!("the fixture is missing at {}: {}", on_disk.display(), error));
    assert_eq!(
        VECTORS_BYTES,
        expected.as_slice(),
        "the embedded fixture must be {} byte-for-byte",
        on_disk.display()
    );
    assert_eq!(VECTORS_FILE, "vectors.kv", "the fixture path is a name");
    assert_eq!(VECTORS_DATA_ROWS, 57);
    let text = std::str::from_utf8(VECTORS_BYTES).expect("the fixture is UTF-8");
    let records = text
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count();
    assert_eq!(records, VECTORS_DATA_ROWS, "one line per record, comments excluded");
    assert_eq!(
        *VECTORS_BYTES.last().expect("a non-empty fixture"),
        b'\n',
        "the file ends with a newline, and the digest covers it"
    );
}

#[test]
fn the_digest_is_the_one_the_specification_declares() {
    let digest = vectors_hash();
    assert_eq!(digest.len(), 32);
    let hex = vectors_hash_hex();
    assert_eq!(hex.len(), 64);
    let text = std::str::from_utf8(&hex).expect("hex is ASCII");
    assert_eq!(text, EXPECTED_DIGEST, "vectors_hash() over the raw file");
    assert!(
        text.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "the hex is lowercase, as the specification prints it"
    );
    assert_ne!(
        text,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "the fixture is not empty"
    );
}
