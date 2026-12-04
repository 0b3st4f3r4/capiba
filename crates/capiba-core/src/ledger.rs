//! Hash-chain criptográfica append-only e árvore binária de Merkle em SHA-256 puro.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::sha256::sha256_hex;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Registro materializado do `audit_ledger` para verificação determinística da cadeia.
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

/// Verifica integralmente uma sequência de registros do `audit_ledger` desde o gênesis.
pub fn verify_records(records: &[LedgerRecord]) -> ChainVerification {
    verify_records_from(records, 1, GENESIS_HASH)
}

/// Verifica uma fatia contígua de registros do `audit_ledger` a partir de `start_seq` e
/// `expected_prev_hash` (usado para auditoria incremental a partir de checkpoints e provas Merkle).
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

/// Calcula a raiz binária de Merkle SHA-256 (compatível bit-a-bit com a especificação).
pub fn compute_merkle_root(hashes: &[String]) -> Option<String> {
    if hashes.is_empty() {
        return None;
    }
    let mut level: Vec<String> = hashes.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = level[level.len() - 1].clone();
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for [left, right] in level.as_chunks::<2>().0 {
            let combined = format!("{left}:{right}");
            next.push(sha256_hex(combined.as_bytes()));
        }
        level = next;
    }
    level.into_iter().next()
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

        // Verifica sufixo a partir de seq=2 usando expected_prev_hash=h1
        let suffix_ok = verify_records_from(&recs[1..], 2, &h1);
        assert!(suffix_ok.valid);
        assert_eq!(suffix_ok.checked_entries, 1);
        assert_eq!(suffix_ok.last_entry_hash, h2);

        let suffix_bad = verify_records_from(&recs[1..], 2, GENESIS_HASH);
        assert!(!suffix_bad.valid);

        // Simula adulteração em seq=1
        recs[0].payload_json = String::from(r#"{"a":999}"#);
        let bad = verify_records(&recs);
        assert!(!bad.valid);
        assert!(bad.error.expect("erro").contains("seq=1"));
    }
}
