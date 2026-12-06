//! Cofre Temporal Anti-Retaliação (`temporal_vault_seals`):
//! registro criptográfico bitemporal (SHA-256 da evidência + assinatura Ed25519 do autor +
//! recibo PQC híbrido Ed25519+ML-DSA-65 + âncora no `audit_ledger`), com ZERO PII e ZERO conteúdo de arquivo.

use capiba_core::sha256::sha256_hex;
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{append_event, canonical_json, utc_now_iso};
use crate::pqc::{
    HybridKeypair, HybridPublicKeyInfo, HybridSignatureEnvelope, consume_capability,
    verify_ed25519_strict_hex,
};

#[derive(Debug, Clone, Deserialize)]
pub struct SealVaultInput {
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
    pub category: String,
    pub sealing_pubkey_hex: String,
    pub sealing_signature_hex: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSealReceiptOut {
    pub seal_id: String,
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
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
    let trimmed = raw.trim().to_ascii_lowercase();
    let decoded = hex::decode(&trimmed).map_err(|_| {
        StoreError::BadRequest(String::from(
            "evidence_sha256 inválido (esperado hexadecimal de 64 caracteres).",
        ))
    })?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        StoreError::BadRequest(String::from(
            "evidence_sha256 deve representar exatamente 32 bytes (64 hex).",
        ))
    })?;
    Ok(hex::encode(bytes))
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

/// Sela criptograficamente um hash SHA-256 de evidência no Cofre Temporal Anti-Retaliação,
/// consumindo o `nonce` anti-replay, registrando no `audit_ledger` e emitindo recibo bitemporal PQC.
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

    if let Some(ref tid) = clean_terr {
        let exists: Option<String> = tx
            .query_row("SELECT id FROM territories WHERE id = ?1", [tid], |r| r.get(0))
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!(
                "Território inexistente: {tid}"
            )));
        }
    }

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
            "territory_id": clean_terr,
            "category": clean_cat,
            "sealing_pubkey_hex": norm_pk,
        }),
        Some(&now_str),
    )?;

    let receipt_payload = json!({
        "version": "capiba:vault-receipt:v1",
        "seal_id": seal_id,
        "evidence_sha256": norm_sha,
        "territory_id": clean_terr,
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
            clean_terr,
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
        territory_id: clean_terr,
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

/// Verifica a integridade de um selo do Cofre Temporal:
/// recalcula o hash SHA-256 do recibo, verifica a assinatura PQC híbrida (`ed25519+ml-dsa-65`),
/// confere consistência com as colunas persistidas e confirma presença no `audit_ledger`.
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

    let pqc_signature_valid = parsed_receipt
        .as_ref()
        .and_then(|v| v.get("pqc_signature"))
        .and_then(|s| serde_json::from_value::<HybridSignatureEnvelope>(s.clone()).ok())
        .is_some_and(|env| {
            let msg = vault_receipt_signing_message(&row.id, &row.receipt_sha256);
            kp.verify(msg.as_bytes(), &env)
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

    let externally_anchored: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM ledger_checkpoints
                WHERE ?1 BETWEEN seq_start AND seq_end
                  AND external_anchor_ref IS NOT NULL
                  AND TRIM(external_anchor_ref) != ''
            )",
            [row.ledger_seq],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;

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
