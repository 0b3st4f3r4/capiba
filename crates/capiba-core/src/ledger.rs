//! Append-only cryptographic hash-chain and binary Merkle tree in pure SHA-256.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::sha256::{Sha256, hex_encode, sha256, sha256_hex};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Materialized `audit_ledger` record for deterministic chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRecord {
    pub seq: i64,
    pub event_type: String,
    pub entity_id: String,
    pub payload_json: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    pub valid: bool,
    pub checked_entries: usize,
    pub last_entry_hash: String,
    pub error: Option<String>,
}

pub fn compute_entry_hash(
    seq: i64,
    event_type: &str,
    entity_id: &str,
    payload_hash: &str,
    prev_hash: &str,
    created_at: &str,
) -> String {
    let preimage = format!("{seq}|{event_type}|{entity_id}|{payload_hash}|{prev_hash}|{created_at}");
    sha256_hex(preimage.as_bytes())
}

/// Verifies an entire sequence of `audit_ledger` records starting from genesis.
pub fn verify_records(records: &[LedgerRecord]) -> ChainVerification {
    verify_records_from(records, 1, GENESIS_HASH)
}

/// Verifies a contiguous slice of `audit_ledger` records starting from `start_seq` and
/// `expected_prev_hash` (used for incremental verification from checkpoints and Merkle proofs).
pub fn verify_records_from(
    records: &[LedgerRecord],
    start_seq: i64,
    expected_prev_hash: &str,
) -> ChainVerification {
    let mut expected_prev = String::from(expected_prev_hash);
    let mut checked = 0usize;

    for (expected_seq, r) in (start_seq..).zip(records.iter()) {
        if r.seq != expected_seq {
            return ChainVerification {
                valid: false,
                checked_entries: checked,
                last_entry_hash: expected_prev,
                error: Some(format!(
                    "Quebra de sequência: esperado seq={expected_seq}, encontrado seq={}.",
                    r.seq
                )),
            };
        }

        let recomputed_payload = sha256_hex(r.payload_json.as_bytes());
        if recomputed_payload != r.payload_hash {
            return ChainVerification {
                valid: false,
                checked_entries: checked,
                last_entry_hash: expected_prev,
                error: Some(format!("Payload adulterado em seq={}.", r.seq)),
            };
        }

        if r.prev_hash != expected_prev {
            return ChainVerification {
                valid: false,
                checked_entries: checked,
                last_entry_hash: expected_prev,
                error: Some(format!("Encadeamento prev_hash quebrado em seq={}.", r.seq)),
            };
        }

        let recomputed_entry = compute_entry_hash(
            r.seq,
            &r.event_type,
            &r.entity_id,
            &r.payload_hash,
            &r.prev_hash,
            &r.created_at,
        );
        if recomputed_entry != r.entry_hash {
            return ChainVerification {
                valid: false,
                checked_entries: checked,
                last_entry_hash: expected_prev,
                error: Some(format!("Hash inválido em seq={}.", r.seq)),
            };
        }

        expected_prev = r.entry_hash.clone();
        checked += 1;
    }

    ChainVerification {
        valid: true,
        checked_entries: checked,
        last_entry_hash: expected_prev,
        error: None,
    }
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let hex_nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Domain-separated leaf hash (`0x00 || leaf_bytes`).
fn hash_merkle_leaf(leaf: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(&[0x00]);
    if let Some(raw32) = decode_hex_32(leaf) {
        hasher.update(&raw32);
    } else {
        hasher.update(leaf.as_bytes());
    }
    hasher.finalize()
}

/// Domain-separated internal node hash (`0x01 || left || right`).
fn hash_merkle_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 65];
    preimage[0] = 0x01;
    preimage[1..33].copy_from_slice(left);
    preimage[33..65].copy_from_slice(right);
    sha256(&preimage)
}

/// Computes the domain-separated binary SHA-256 Merkle root (`0x00` leaves, `0x01` internal nodes,
/// promoting unpaired odd nodes without duplication).
pub fn compute_merkle_root(hashes: &[String]) -> Option<String> {
    if hashes.is_empty() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = hashes.iter().map(|h| hash_merkle_leaf(h)).collect();
    while level.len() > 1 {
        let pairs = level.len() / 2;
        let has_odd = level.len() % 2 == 1;
        let mut next = Vec::with_capacity(pairs + usize::from(has_odd));
        for i in 0..pairs {
            next.push(hash_merkle_internal(&level[2 * i], &level[2 * i + 1]));
        }
        if has_odd {
            next.push(level[level.len() - 1]);
        }
        level = next;
    }
    Some(hex_encode(&level[0]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_and_merkle_verification() {
        let p1 = r#"{"a":1}"#;
        let ph1 = sha256_hex(p1.as_bytes());
        let h1 = compute_entry_hash(1, "signal_created", "s1", &ph1, GENESIS_HASH, "2026-01-01T00:00:00Z");

        let p2 = r#"{"b":2}"#;
        let ph2 = sha256_hex(p2.as_bytes());
        let h2 = compute_entry_hash(2, "signal_corroborated", "s1", &ph2, &h1, "2026-01-01T00:01:00Z");

        let mut recs = alloc::vec![
            LedgerRecord {
                seq: 1,
                event_type: String::from("signal_created"),
                entity_id: String::from("s1"),
                payload_json: String::from(p1),
                payload_hash: ph1,
                prev_hash: String::from(GENESIS_HASH),
                entry_hash: h1.clone(),
                created_at: String::from("2026-01-01T00:00:00Z"),
            },
            LedgerRecord {
                seq: 2,
                event_type: String::from("signal_corroborated"),
                entity_id: String::from("s1"),
                payload_json: String::from(p2),
                payload_hash: ph2,
                prev_hash: h1.clone(),
                entry_hash: h2.clone(),
                created_at: String::from("2026-01-01T00:01:00Z"),
            },
        ];

        let ok = verify_records(&recs);
        assert!(ok.valid);
        assert_eq!(ok.checked_entries, 2);
        assert_eq!(compute_merkle_root(&[h1.clone(), h2.clone()]).expect("root").len(), 64);

        // Verify suffix starting at seq=2 using expected_prev_hash=h1
        let suffix_ok = verify_records_from(&recs[1..], 2, &h1);
        assert!(suffix_ok.valid);
        assert_eq!(suffix_ok.checked_entries, 1);
        assert_eq!(suffix_ok.last_entry_hash, h2);

        let suffix_bad = verify_records_from(&recs[1..], 2, GENESIS_HASH);
        assert!(!suffix_bad.valid);

        // Simulate tampering at seq=1
        recs[0].payload_json = String::from(r#"{"a":999}"#);
        let bad = verify_records(&recs);
        assert!(!bad.valid);
        assert!(bad.error.expect("error").contains("seq=1"));
    }

    #[test]
    fn merkle_domain_separation_and_odd_leaf_non_duplication() {
        let a = sha256_hex(b"leaf-a");
        let b = sha256_hex(b"leaf-b");
        let c = sha256_hex(b"leaf-c");

        // Odd leaf [A, B, C] must NOT collide with [A, B, C, C]
        let root_3 = compute_merkle_root(&[a.clone(), b.clone(), c.clone()]).expect("3");
        let root_4_dup = compute_merkle_root(&[a.clone(), b.clone(), c.clone(), c.clone()]).expect("4");
        assert_ne!(root_3, root_4_dup, "odd leaf must not be duplicated");

        // [A] must NOT collide with [A, A]
        let root_1 = compute_merkle_root(core::slice::from_ref(&a)).expect("1");
        let root_2_dup = compute_merkle_root(&[a.clone(), a.clone()]).expect("2");
        assert_ne!(root_1, root_2_dup);

        // Domain separation: 1-leaf tree whose leaf equals internal hash H(0x01 || L(A) || L(B))
        // must NOT equal the 2-leaf tree [A, B] because leaves use 0x00 prefix.
        let root_ab = compute_merkle_root(&[a, b]).expect("ab");
        let forged_single_leaf_bytes = decode_hex_32(&root_ab).expect("hex32");
        assert_ne!(
            compute_merkle_root(core::slice::from_ref(&root_ab)).expect("single"),
            root_ab
        );
        // Verify exact RFC6962-style 0x00 / 0x01 construction for single leaf
        let mut expected_single = [0u8; 33];
        expected_single[0] = 0x00;
        expected_single[1..33].copy_from_slice(&forged_single_leaf_bytes);
        assert_eq!(
            compute_merkle_root(&[root_ab]).expect("single"),
            hex_encode(&sha256(&expected_single))
        );
    }
}
