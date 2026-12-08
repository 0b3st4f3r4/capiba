//! Anti-Retaliation Temporal Vault (`temporal_vault_seals`):
//! bitemporal cryptographic record (evidence SHA-256 + author Ed25519 signature +
//! hybrid PQC receipt Ed25519+ML-DSA-65 + `audit_ledger` anchor), with ZERO PII and ZERO file contents.

use capiba_core::sha256::sha256_hex;
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{
    LedgerCheckpointOut, append_event, canonical_json, list_pqc_key_epochs, utc_now_iso,
    verify_checkpoint_hybrid_sig_with_epochs,
};
use crate::pqc::{
    HybridKeypair, HybridPublicKeyInfo, HybridSignatureEnvelope, consume_capability,
    verify_ed25519_strict_hex, verify_with_key_epochs,
};

#[derive(Debug, Clone, Deserialize)]
pub struct SealVaultInput {
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
    pub category: String,
    pub sealing_pubkey_hex: String,
    pub sealing_signature_hex: String,
    pub nonce: String,
    #[serde(default)]
    pub protective_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSealReceiptOut {
    pub seal_id: String,
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
    pub territory_commitment: Option<String>,
    pub blinded: bool,
    pub category: String,
    pub sealing_pubkey_hex: String,
    pub sealing_signature_hex: String,
    pub receipt_json: String,
    pub receipt_sha256: String,
    pub pqc_signature: HybridSignatureEnvelope,
    pub server_public_key: HybridPublicKeyInfo,
    pub ledger_seq: i64,
    pub ledger_entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultVerificationOut {
    pub seal_id: String,
    pub valid: bool,
    pub receipt_hash_valid: bool,
    pub pqc_signature_valid: bool,
    pub ledger_present: bool,
    pub fields_consistent: bool,
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
    pub category: String,
    pub sealing_pubkey_hex: String,
    pub receipt_sha256: String,
    pub ledger_seq: i64,
    pub created_at: String,
    pub reason: String,
    #[serde(default)]
    pub externally_anchored: bool,
}

pub fn temporal_vault_sealing_message(
    evidence_sha256: &str,
    territory_id: Option<&str>,
    category: &str,
    nonce: &str,
) -> String {
    format!(
        "capiba:vault:v1|{}|{}|{}|{}",
        evidence_sha256,
        territory_id.unwrap_or(""),
        category,
        nonce
    )
}

pub(crate) fn validate_sha256_hex(raw: &str) -> StoreResult<String> {
    capiba_core::sha256::parse_sha256_hex(raw).ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "evidence_sha256 inválido (esperado hexadecimal de 64 caracteres).",
        ))
    })
}

pub(crate) fn validate_token_field(raw: &str, label: &str, max_len: usize) -> StoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(StoreError::BadRequest(format!(
            "{label} inválido (deve ter entre 1 e {max_len} caracteres)."
        )));
    }
    if trimmed.contains('|') || trimmed.chars().any(|c| c.is_control()) {
        return Err(StoreError::BadRequest(format!(
            "{label} contém caracteres não permitidos."
        )));
    }
    Ok(String::from(trimmed))
}

pub(crate) fn vault_receipt_signing_message(seal_id: &str, receipt_sha256: &str) -> String {
    format!("capiba:vault-receipt:v1|{seal_id}|{receipt_sha256}")
}

/// Cryptographically seals an evidence SHA-256 hash in the Anti-Retaliation Temporal Vault,
/// consuming the anti-replay `nonce`, recording in `audit_ledger`, and issuing a bitemporal PQC receipt.
pub fn seal_temporal_vault_evidence(
    conn: &mut Connection,
    kp: &HybridKeypair,
    input: &SealVaultInput,
) -> StoreResult<VaultSealReceiptOut> {
    let norm_sha = validate_sha256_hex(&input.evidence_sha256)?;
    let clean_cat = validate_token_field(&input.category, "category", 128)?;
    let clean_nonce = validate_token_field(&input.nonce, "nonce", 256)?;
    let clean_terr = match input
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(t) => Some(validate_token_field(t, "territory_id", 128)?),
        None => None,
    };

    let norm_pk = input.sealing_pubkey_hex.trim().to_ascii_lowercase();
    let norm_sig = input.sealing_signature_hex.trim().to_ascii_lowercase();
    let sealing_msg = temporal_vault_sealing_message(
        &norm_sha,
        clean_terr.as_deref(),
        &clean_cat,
        &clean_nonce,
    );

    if !verify_ed25519_strict_hex(&norm_pk, sealing_msg.as_bytes(), &norm_sig) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 de selagem no cofre inválida."),
        });
    }

    let tx = conn.transaction()?;

    let mut territory_pop_opt: Option<i64> = None;
    if let Some(ref tid) = clean_terr {
        let exists: Option<String> = tx
            .query_row("SELECT id FROM territories WHERE id = ?1", [tid], |r| r.get(0))
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!(
                "Território inexistente: {tid}"
            )));
        }
        let pop_x10k: Option<i64> = tx
            .query_row(
                "SELECT ti.metric_value_x10000
                 FROM territory_indicators ti
                 WHERE ti.territory_id = ?1 AND ti.metric_key = 'populacao_total'
                 ORDER BY ti.reference_year DESC
                 LIMIT 1",
                [tid],
                |r| r.get(0),
            )
            .optional()?;
        territory_pop_opt = pop_x10k.map(|v| (v / 10_000).max(0));
    }

    let should_blind = input.protective_mode
        || capiba_core::privacy::requires_small_cell_suppression(
            territory_pop_opt,
            capiba_core::privacy::MIN_SIGNAL_DISCLOSURE_K,
        );
    let territory_commitment = if should_blind {
        clean_terr.as_ref().map(|tid| {
            sha256_hex(format!("capiba:vault-terr:v1|{tid}|{clean_nonce}").as_bytes())
        })
    } else {
        None
    };
    let persisted_terr: Option<String> = if should_blind { None } else { clean_terr };

    let cap_id_hex = sha256_hex(format!("capiba:vault:v1|{norm_pk}|{clean_nonce}").as_bytes());
    let expires_at = (Utc::now() + Duration::hours(24)).to_rfc3339();
    if !consume_capability(&tx, &cap_id_hex, &expires_at)? {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce de selagem já utilizado (replay bloqueado)."),
        });
    }

    let seal_id = Uuid::new_v4().to_string();
    let now_str = utc_now_iso();

    let ledger_entry = append_event(
        &tx,
        "temporal_vault_sealed",
        &seal_id,
        &json!({
            "seal_id": seal_id,
            "evidence_sha256": norm_sha,
            "territory_id": persisted_terr,
            "territory_commitment": territory_commitment,
            "blinded": should_blind,
            "category": clean_cat,
            "sealing_pubkey_hex": norm_pk,
        }),
        Some(&now_str),
    )?;

    let receipt_payload = json!({
        "version": "capiba:vault-receipt:v1",
        "seal_id": seal_id,
        "evidence_sha256": norm_sha,
        "territory_id": persisted_terr,
        "territory_commitment": territory_commitment,
        "blinded": should_blind,
        "category": clean_cat,
        "sealing_pubkey_hex": norm_pk,
        "sealing_signature_hex": norm_sig,
        "ledger_seq": ledger_entry.seq,
        "ledger_entry_hash": ledger_entry.entry_hash,
        "ledger_payload_hash": ledger_entry.payload_hash,
        "created_at": now_str,
    });
    let receipt_payload_canonical = canonical_json(&receipt_payload);
    let receipt_sha256 = sha256_hex(receipt_payload_canonical.as_bytes());
    let sign_msg = vault_receipt_signing_message(&seal_id, &receipt_sha256);
    let pqc_signature = kp.sign(sign_msg.as_bytes())?;
    let server_public_key = kp.public_key_info();

    let full_receipt = json!({
        "payload": receipt_payload,
        "receipt_sha256": receipt_sha256,
        "pqc_signature": pqc_signature,
        "server_public_key_fingerprint": server_public_key.key_fingerprint_sha256,
    });
    let receipt_json = canonical_json(&full_receipt);

    tx.execute(
        "INSERT INTO temporal_vault_seals (
            id, evidence_sha256, territory_id, category,
            sealing_pubkey_hex, sealing_signature_hex,
            receipt_json, receipt_sha256, ledger_seq, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            seal_id,
            norm_sha,
            persisted_terr,
            clean_cat,
            norm_pk,
            norm_sig,
            receipt_json,
            receipt_sha256,
            ledger_entry.seq,
            now_str,
        ],
    )?;

    tx.commit()?;

    Ok(VaultSealReceiptOut {
        seal_id,
        evidence_sha256: norm_sha,
        territory_id: persisted_terr,
        territory_commitment,
        blinded: should_blind,
        category: clean_cat,
        sealing_pubkey_hex: norm_pk,
        sealing_signature_hex: norm_sig,
        receipt_json,
        receipt_sha256,
        pqc_signature,
        server_public_key,
        ledger_seq: ledger_entry.seq,
        ledger_entry_hash: ledger_entry.entry_hash,
        created_at: now_str,
    })
}

struct StoredVaultSealRow {
    id: String,
    evidence_sha256: String,
    territory_id: Option<String>,
    category: String,
    sealing_pubkey_hex: String,
    sealing_signature_hex: String,
    receipt_json: String,
    receipt_sha256: String,
    ledger_seq: i64,
    created_at: String,
}

/// Verifies the integrity of a Temporal Vault seal:
/// recomputes the receipt SHA-256 hash, verifies the hybrid PQC signature (`ed25519+ml-dsa-65`),
/// checks consistency against persisted columns, and confirms presence in `audit_ledger`.
pub fn verify_temporal_vault_seal(
    conn: &Connection,
    kp: &HybridKeypair,
    seal_id: &str,
) -> StoreResult<VaultVerificationOut> {
    let row: Option<StoredVaultSealRow> = conn
        .query_row(
            "SELECT id, evidence_sha256, territory_id, category,
                    sealing_pubkey_hex, sealing_signature_hex,
                    receipt_json, receipt_sha256, ledger_seq, created_at
             FROM temporal_vault_seals
             WHERE id = ?1",
            [seal_id],
            |r| {
                Ok(StoredVaultSealRow {
                    id: r.get(0)?,
                    evidence_sha256: r.get(1)?,
                    territory_id: r.get(2)?,
                    category: r.get(3)?,
                    sealing_pubkey_hex: r.get(4)?,
                    sealing_signature_hex: r.get(5)?,
                    receipt_json: r.get(6)?,
                    receipt_sha256: r.get(7)?,
                    ledger_seq: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()?;

    let Some(row) = row else {
        return Err(StoreError::NotFound(format!(
            "Selo do cofre temporal inexistente: {seal_id}"
        )));
    };

    let parsed_receipt: Option<Value> = serde_json::from_str(&row.receipt_json).ok();
    let payload_opt = parsed_receipt.as_ref().and_then(|v| v.get("payload"));

    let receipt_hash_valid = payload_opt.is_some_and(|payload| {
        let recomputed = sha256_hex(canonical_json(payload).as_bytes());
        let embedded = parsed_receipt
            .as_ref()
            .and_then(|v| v.get("receipt_sha256"))
            .and_then(Value::as_str);
        recomputed == row.receipt_sha256 && embedded == Some(row.receipt_sha256.as_str())
    });

    let fields_consistent = payload_opt.is_some_and(|payload| {
        let p_terr = payload.get("territory_id").and_then(Value::as_str);
        payload.get("version").and_then(Value::as_str) == Some("capiba:vault-receipt:v1")
            && payload.get("seal_id").and_then(Value::as_str) == Some(row.id.as_str())
            && payload.get("evidence_sha256").and_then(Value::as_str)
                == Some(row.evidence_sha256.as_str())
            && p_terr == row.territory_id.as_deref()
            && payload.get("category").and_then(Value::as_str) == Some(row.category.as_str())
            && payload.get("sealing_pubkey_hex").and_then(Value::as_str)
                == Some(row.sealing_pubkey_hex.as_str())
            && payload.get("sealing_signature_hex").and_then(Value::as_str)
                == Some(row.sealing_signature_hex.as_str())
            && payload.get("ledger_seq").and_then(Value::as_i64) == Some(row.ledger_seq)
            && payload.get("created_at").and_then(Value::as_str) == Some(row.created_at.as_str())
    });

    let pqc_epochs = list_pqc_key_epochs(conn)?;
    let pqc_signature_valid = parsed_receipt
        .as_ref()
        .and_then(|v| v.get("pqc_signature"))
        .and_then(|s| serde_json::from_value::<HybridSignatureEnvelope>(s.clone()).ok())
        .is_some_and(|env| {
            let msg = vault_receipt_signing_message(&row.id, &row.receipt_sha256);
            verify_with_key_epochs(kp, &pqc_epochs, row.ledger_seq, msg.as_bytes(), &env)
        });

    let ledger_row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT payload_json, payload_hash, entry_hash
             FROM audit_ledger
             WHERE seq = ?1 AND event_type = 'temporal_vault_sealed' AND entity_id = ?2",
            params![row.ledger_seq, row.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let ledger_present = ledger_row.is_some_and(|(l_json, l_payload_hash, l_entry_hash)| {
        let entry_match = payload_opt.is_some_and(|p| {
            p.get("ledger_entry_hash").and_then(Value::as_str) == Some(l_entry_hash.as_str())
                && p.get("ledger_payload_hash").and_then(Value::as_str)
                    == Some(l_payload_hash.as_str())
        });
        let content_match = serde_json::from_str::<Value>(&l_json)
            .ok()
            .is_some_and(|lv| {
                lv.get("seal_id").and_then(Value::as_str) == Some(row.id.as_str())
                    && lv.get("evidence_sha256").and_then(Value::as_str)
                        == Some(row.evidence_sha256.as_str())
                    && lv.get("sealing_pubkey_hex").and_then(Value::as_str)
                        == Some(row.sealing_pubkey_hex.as_str())
            });
        entry_match && content_match
    });

    let valid = receipt_hash_valid && pqc_signature_valid && ledger_present && fields_consistent;
    let reason = if valid {
        String::from("Selo íntegro: hash do recibo, assinatura PQC e âncora no audit_ledger verificados.")
    } else {
        let mut issues = Vec::new();
        if !receipt_hash_valid {
            issues.push("hash do recibo inválido");
        }
        if !fields_consistent {
            issues.push("divergência entre colunas e recibo");
        }
        if !pqc_signature_valid {
            issues.push("assinatura PQC inválida");
        }
        if !ledger_present {
            issues.push("âncora ausente ou divergente no audit_ledger");
        }
        format!("Falha de verificação do cofre temporal: {}.", issues.join("; "))
    };

    let externally_anchored: bool = {
        let mut stmt = conn.prepare(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints
             WHERE ?1 BETWEEN seq_start AND seq_end
               AND external_anchor_ref IS NOT NULL
               AND TRIM(external_anchor_ref) != ''
             ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([row.ledger_seq], |r| {
                Ok(LedgerCheckpointOut {
                    id: r.get(0)?,
                    seq_start: r.get(1)?,
                    seq_end: r.get(2)?,
                    entry_count: r.get(3)?,
                    merkle_root: r.get(4)?,
                    last_entry_hash: r.get(5)?,
                    external_anchor_ref: r.get(6)?,
                    signature_scheme: r.get(7)?,
                    signature_hex: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter()
            .any(|cp| verify_checkpoint_hybrid_sig_with_epochs(cp, kp, &pqc_epochs) == Some(true))
    };

    Ok(VaultVerificationOut {
        seal_id: row.id,
        valid,
        receipt_hash_valid,
        pqc_signature_valid,
        ledger_present,
        fields_consistent,
        evidence_sha256: row.evidence_sha256,
        territory_id: row.territory_id,
        category: row.category,
        sealing_pubkey_hex: row.sealing_pubkey_hex,
        receipt_sha256: row.receipt_sha256,
        ledger_seq: row.ledger_seq,
        created_at: row.created_at,
        reason,
        externally_anchored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger_repo::create_signed_checkpoint;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn dec150_externally_anchored_requires_valid_hybrid_checkpoint_signature() {
        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let kp = HybridKeypair::from_seed_material("test-dec150-vault-seed").expect("kp");
        let author_sk = SigningKey::from_bytes(&[42_u8; 32]);
        let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());

        let make_seal = |conn: &mut Connection, tag: &str, ch: &str| {
            let ev_sha = ch.repeat(64);
            let msg = temporal_vault_sealing_message(&ev_sha, None, "denuncia", tag);
            let author_sig_hex = hex::encode(author_sk.sign(msg.as_bytes()).to_bytes());
            seal_temporal_vault_evidence(
                conn,
                &kp,
                &SealVaultInput {
                    evidence_sha256: ev_sha,
                    territory_id: None,
                    category: String::from("denuncia"),
                    sealing_pubkey_hex: author_pk_hex.clone(),
                    sealing_signature_hex: author_sig_hex,
                    nonce: String::from(tag),
                    protective_mode: false,
                },
            )
            .expect("seal vault")
        };

        // 1. Unsigned checkpoint with external_anchor_ref must NOT count as externally_anchored
        let r1 = make_seal(&mut conn, "nonce-dec150-1", "a");
        let _cp1 = create_signed_checkpoint(&conn, Some("ots:anchor-1"), None, None)
            .expect("unsigned cp");
        let ver_unsigned =
            verify_temporal_vault_seal(&conn, &kp, &r1.seal_id).expect("verify unsigned");
        assert!(!ver_unsigned.externally_anchored);

        // 2. Checkpoint signed by wrong/untrusted key with external_anchor_ref must NOT count either
        let r2 = make_seal(&mut conn, "nonce-dec150-2", "b");
        let wrong_kp = HybridKeypair::from_seed_material("wrong-dec150-key-seed").expect("wrong kp");
        let _cp2 = create_signed_checkpoint(&conn, Some("ots:anchor-2"), Some(&wrong_kp), None)
            .expect("wrong-signed cp");
        let ver_tampered =
            verify_temporal_vault_seal(&conn, &kp, &r2.seal_id).expect("verify wrong key");
        assert!(!ver_tampered.externally_anchored);

        // 3. Properly signed checkpoint with external_anchor_ref sets externally_anchored = true
        let r3 = make_seal(&mut conn, "nonce-dec150-3", "c");
        let _cp3 = create_signed_checkpoint(&conn, Some("ots:anchor-3"), Some(&kp), None)
            .expect("valid signed cp");
        let ver_valid =
            verify_temporal_vault_seal(&conn, &kp, &r3.seal_id).expect("verify valid");
        assert!(ver_valid.externally_anchored);
    }

    #[test]
    fn small_cell_under_5k_pop_auto_blinds_vault_seal_and_preserves_verification() {
        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-01-01T00:00:00Z";
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('ter_mun_small', NULL, 'municipality', 'Ingazeira', '2607109', '{}', ?1)",
            params![now],
        )
        .expect("insert territory");
        conn.execute(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES ('ter_mun_small', 'populacao_total', 45000000, 'hab', 2025, 'ibge', ?1)",
            params![now],
        )
        .expect("insert small pop");

        let kp = HybridKeypair::from_seed_material("test-small-cell-vault").expect("kp");
        let author_sk = SigningKey::from_bytes(&[77_u8; 32]);
        let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
        let ev_sha = "d".repeat(64);
        let msg = temporal_vault_sealing_message(
            &ev_sha,
            Some("ter_mun_small"),
            "retaliacao_ameaca",
            "nonce-small-1",
        );
        let sig_hex = hex::encode(author_sk.sign(msg.as_bytes()).to_bytes());

        let receipt = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: ev_sha,
                territory_id: Some(String::from("ter_mun_small")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: author_pk_hex,
                sealing_signature_hex: sig_hex,
                nonce: String::from("nonce-small-1"),
                protective_mode: false,
            },
        )
        .expect("seal blinded small cell");

        assert!(receipt.blinded);
        assert!(receipt.territory_id.is_none());
        assert!(receipt.territory_commitment.is_some());

        let ver = verify_temporal_vault_seal(&conn, &kp, &receipt.seal_id).expect("verify blinded");
        assert!(ver.valid);
        assert!(ver.fields_consistent);
        assert!(ver.ledger_present);
    }
}
