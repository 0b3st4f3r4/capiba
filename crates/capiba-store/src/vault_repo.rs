//! Anti-Retaliation Temporal Vault (`temporal_vault_seals`):
//! bitemporal cryptographic record (evidence SHA-256 + author Ed25519 signature +
//! hybrid PQC receipt Ed25519+ML-DSA-65 + `audit_ledger` anchor), with ZERO PII and ZERO file contents.

use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use chrono::{Duration, Utc};
use rand::RngCore;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::{Value, json};
#[cfg(feature = "sqlite")]
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{
    LedgerCheckpointOut, append_event, canonical_json, list_pqc_key_epochs, utc_now_iso,
    verify_checkpoint_hybrid_sig_with_epochs,
};
use crate::pqc::{
    HybridPublicKeyInfo, HybridSignatureEnvelope, is_valid_ed25519_pubkey_and_sig_format,
    verify_ed25519_strict_hex,
};
#[cfg(feature = "sqlite")]
use crate::pqc::{HybridKeypair, consume_capability, verify_with_key_epochs};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_salt_hex: Option<String>,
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

/// Canonical v2 sealing message binding `protective_mode` into the citizen Ed25519 signature
/// to prevent MITM downgrade of `protective_mode: true -> false`.
pub fn temporal_vault_sealing_message_v2(
    evidence_sha256: &str,
    territory_id: Option<&str>,
    category: &str,
    nonce: &str,
    protective_mode: bool,
) -> String {
    format!(
        "capiba:vault:v2|{}|{}|{}|{}|{}",
        evidence_sha256,
        territory_id.unwrap_or(""),
        category,
        nonce,
        if protective_mode { 1 } else { 0 }
    )
}

/// Returns `true` only when `anchor_ref` names a genuine external witness/TSA/blockchain/WORM
/// anchor rather than an internal/local self-attestation (`jsonl:`, `file:`, `local:`, `self:`, etc.).
#[must_use]
pub fn is_valid_external_anchor_ref(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('/')
        || lower.starts_with("./")
        || lower.starts_with("../")
        || lower.starts_with("data/")
        || lower.starts_with("jsonl:")
        || lower.starts_with("file:")
        || lower.starts_with("local:")
        || lower.starts_with("self:")
        || lower.starts_with("internal:")
        || lower.starts_with("sqlite:")
        || lower.starts_with("postgres:")
        || lower.starts_with("redb:")
        || lower.starts_with("http://127.")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://127.")
        || lower.starts_with("https://localhost")
        || lower.starts_with("https://[::1]")
    {
        return false;
    }
    if lower.ends_with(".jsonl") && !lower.starts_with("s3://") && !lower.starts_with("https://") {
        return false;
    }
    const ALLOWED_PREFIXES: &[&str] = &[
        "ots:",
        "tsa:",
        "rfc3161:",
        "icp-brasil:",
        "frost:",
        "super-checkpoint:",
        "s3:",
        "worm:",
        "rekor:",
        "ct:",
        "btc:",
        "arweave:",
        "https://",
    ];
    ALLOWED_PREFIXES.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.trim().is_empty())
    })
}

pub(crate) fn verify_vault_sealing_signature(
    norm_pk: &str,
    norm_sig: &str,
    norm_sha: &str,
    clean_terr: Option<&str>,
    clean_cat: &str,
    clean_nonce: &str,
    protective_mode: bool,
) -> bool {
    let v2_msg = temporal_vault_sealing_message_v2(
        norm_sha,
        clean_terr,
        clean_cat,
        clean_nonce,
        protective_mode,
    );
    if verify_ed25519_strict_hex(norm_pk, v2_msg.as_bytes(), norm_sig) {
        return true;
    }
    if !protective_mode {
        let v1_msg =
            temporal_vault_sealing_message(norm_sha, clean_terr, clean_cat, clean_nonce);
        return verify_ed25519_strict_hex(norm_pk, v1_msg.as_bytes(), norm_sig);
    }
    false
}

/// Cryptographically verifies the author's `sealing_signature_hex` from stored vault receipt fields
/// and optional `(territory_id, seal_salt_hex)` unblinding proof when the seal is territory-blinded.
#[must_use]
pub fn verify_stored_vault_author_signature(
    receipt_payload: &Value,
    evidence_sha256: &str,
    territory_id: Option<&str>,
    category: &str,
    sealing_pubkey_hex: &str,
    sealing_signature_hex: &str,
    unblind_proof: Option<(&str, &str)>,
) -> bool {
    if !is_valid_ed25519_pubkey_and_sig_format(sealing_pubkey_hex, sealing_signature_hex) {
        return false;
    }
    let blinded = receipt_payload
        .get("blinded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let protective_mode = receipt_payload
        .get("protective_mode")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sealing_nonce = receipt_payload.get("sealing_nonce").and_then(Value::as_str);

    if let Some((unblind_tid, salt_hex)) = unblind_proof {
        let clean_tid = unblind_tid.trim();
        let clean_salt = salt_hex.trim();
        if clean_tid.is_empty() || clean_salt.is_empty() {
            return false;
        }
        if let Some(commitment) = receipt_payload
            .get("territory_commitment")
            .and_then(Value::as_str)
            && compute_territory_commitment_v2(clean_tid, clean_salt) != commitment
        {
            return false;
        }
        let Some(nonce) = sealing_nonce else {
            return false;
        };
        return verify_vault_sealing_signature(
            sealing_pubkey_hex,
            sealing_signature_hex,
            evidence_sha256,
            Some(clean_tid),
            category,
            nonce,
            protective_mode,
        );
    }

    if !blinded {
        if let Some(nonce) = sealing_nonce {
            return verify_vault_sealing_signature(
                sealing_pubkey_hex,
                sealing_signature_hex,
                evidence_sha256,
                territory_id,
                category,
                nonce,
                protective_mode,
            );
        }
    }
    true
}

pub(crate) fn generate_vault_seal_salt_hex() -> String {
    let mut salt = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    hex::encode(salt)
}

pub(crate) fn compute_territory_commitment_v2(tid: &str, seal_salt_hex: &str) -> String {
    sha256_hex(format!("capiba:vault-terr:v2|{tid}|{seal_salt_hex}").as_bytes())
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
#[cfg(feature = "sqlite")]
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
    if !is_valid_ed25519_pubkey_and_sig_format(&norm_pk, &norm_sig)
        || !verify_vault_sealing_signature(
            &norm_pk,
            &norm_sig,
            &norm_sha,
            clean_terr.as_deref(),
            &clean_cat,
            &clean_nonce,
            input.protective_mode,
        )
    {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 de selagem no cofre inválida."),
        });
    }

    let tx = conn.transaction()?;

    let mut territory_pop_opt: Option<i64> = None;
    let mut territory_level_opt: Option<String> = None;
    if let Some(ref tid) = clean_terr {
        let level_opt: Option<String> = tx
            .query_row("SELECT level FROM territories WHERE id = ?1", [tid], |r| r.get(0))
            .optional()?;
        let Some(level) = level_opt else {
            return Err(StoreError::NotFound(format!(
                "Território inexistente: {tid}"
            )));
        };
        territory_level_opt = Some(level);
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
        || (clean_terr.is_some()
            && capiba_core::privacy::requires_small_cell_suppression_for_level(
                territory_pop_opt,
                capiba_core::privacy::MIN_SIGNAL_DISCLOSURE_K,
                territory_level_opt.as_deref(),
            ));
    let (territory_commitment, seal_salt_hex) = if should_blind {
        if let Some(ref tid) = clean_terr {
            let salt_hex = generate_vault_seal_salt_hex();
            let commitment = compute_territory_commitment_v2(tid, &salt_hex);
            (Some(commitment), Some(salt_hex))
        } else {
            (None, None)
        }
    } else {
        (None, None)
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
        "protective_mode": input.protective_mode,
        "sealing_nonce": clean_nonce,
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
        seal_salt_hex,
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

#[cfg(feature = "sqlite")]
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
/// recomputes the receipt SHA-256 hash, cryptographically checks `sealing_signature_hex`,
/// verifies the hybrid PQC signature (`ed25519+ml-dsa-65`), checks consistency against
/// persisted columns, confirms presence in `audit_ledger`, and validates real external anchors.
#[cfg(feature = "sqlite")]
pub fn verify_temporal_vault_seal(
    conn: &Connection,
    kp: &HybridKeypair,
    seal_id: &str,
) -> StoreResult<VaultVerificationOut> {
    verify_temporal_vault_seal_with_unblind(conn, kp, seal_id, None)
}

/// Verifies a Temporal Vault seal with optional `(territory_id, seal_salt_hex)` unblinding
/// proof so blinded seals can also be cryptographically verified against `sealing_signature_hex`.
#[cfg(feature = "sqlite")]
pub fn verify_temporal_vault_seal_with_unblind(
    conn: &Connection,
    kp: &HybridKeypair,
    seal_id: &str,
    unblind_proof: Option<(&str, &str)>,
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

    let author_signature_valid = payload_opt.is_some_and(|payload| {
        verify_stored_vault_author_signature(
            payload,
            &row.evidence_sha256,
            row.territory_id.as_deref(),
            &row.category,
            &row.sealing_pubkey_hex,
            &row.sealing_signature_hex,
            unblind_proof,
        )
    });

    let valid = receipt_hash_valid
        && pqc_signature_valid
        && ledger_present
        && fields_consistent
        && author_signature_valid;
    let reason = if valid {
        String::from("Selo íntegro: assinatura Ed25519 do autor, hash do recibo, assinatura PQC e âncora no audit_ledger verificados.")
    } else {
        let mut issues = Vec::new();
        if !receipt_hash_valid {
            issues.push("hash do recibo inválido");
        }
        if !fields_consistent {
            issues.push("divergência entre colunas e recibo");
        }
        if !author_signature_valid {
            issues.push("assinatura Ed25519 de selagem (sealing_signature_hex) inválida");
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
        rows.iter().any(|cp| {
            cp.external_anchor_ref
                .as_deref()
                .is_some_and(is_valid_external_anchor_ref)
                && verify_checkpoint_hybrid_sig_with_epochs(cp, kp, &pqc_epochs) == Some(true)
        })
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

#[cfg(all(test, feature = "sqlite"))]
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

    #[test]
    fn vault_v2_blocks_protective_mode_downgrade_blinds_submunicipal_and_uses_csprng_salt() {
        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-01-01T00:00:00Z";
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '{}', '2026-01-01T00:00:00Z'),
                ('br-pe-recife-ibura', 'br-pe-recife', 'neighborhood', 'Ibura', NULL, '{}', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES ('br-pe-recife', 'populacao_total', 15000000000, 'hab', 2025, 'ibge', '2026-01-01T00:00:00Z');",
        )
        .expect("seed");
        let _ = now;

        let kp = HybridKeypair::from_seed_material("test-vault-v2-seed").expect("kp");
        let sk = SigningKey::from_bytes(&[88_u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let ev_sha = "e".repeat(64);

        // 1. v2 signature signed with protective_mode = true
        let msg_v2_prot = temporal_vault_sealing_message_v2(
            &ev_sha,
            Some("br-pe-recife"),
            "retaliacao_ameaca",
            "nonce-v2-1",
            true,
        );
        let sig_prot = hex::encode(sk.sign(msg_v2_prot.as_bytes()).to_bytes());

        // MITM flips protective_mode -> false: MUST FAIL 401
        let err_mitm = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: ev_sha.clone(),
                territory_id: Some(String::from("br-pe-recife")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: sig_prot.clone(),
                nonce: String::from("nonce-v2-1"),
                protective_mode: false,
            },
        );
        assert!(err_mitm.is_err(), "MITM downgrade protective_mode true->false must fail");

        // Legacy v1 signature with protective_mode = true MUST FAIL
        let msg_v1 = temporal_vault_sealing_message(
            &ev_sha,
            Some("br-pe-recife"),
            "retaliacao_ameaca",
            "nonce-v2-1",
        );
        let sig_v1 = hex::encode(sk.sign(msg_v1.as_bytes()).to_bytes());
        assert!(
            seal_temporal_vault_evidence(
                &mut conn,
                &kp,
                &SealVaultInput {
                    evidence_sha256: ev_sha.clone(),
                    territory_id: Some(String::from("br-pe-recife")),
                    category: String::from("retaliacao_ameaca"),
                    sealing_pubkey_hex: pk_hex.clone(),
                    sealing_signature_hex: sig_v1,
                    nonce: String::from("nonce-v2-1"),
                    protective_mode: true,
                },
            )
            .is_err(),
            "legacy v1 must be rejected when protective_mode == true"
        );

        // Valid protective_mode = true with v2 signature succeeds, returns CSPRNG seal_salt_hex,
        // and NEVER persists seal_salt_hex in audit_ledger or receipt_json
        let receipt = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: ev_sha.clone(),
                territory_id: Some(String::from("br-pe-recife")),
                category: String::from("retaliacao_ameaca"),
                sealing_pubkey_hex: pk_hex.clone(),
                sealing_signature_hex: sig_prot,
                nonce: String::from("nonce-v2-1"),
                protective_mode: true,
            },
        )
        .expect("v2 protective seal succeeds");
        assert!(receipt.blinded);
        assert!(receipt.territory_id.is_none());
        let salt_hex = receipt.seal_salt_hex.as_ref().expect("seal_salt_hex returned");
        assert_eq!(salt_hex.len(), 64);
        assert_eq!(
            receipt.territory_commitment.as_deref(),
            Some(compute_territory_commitment_v2("br-pe-recife", salt_hex).as_str())
        );
        assert!(!receipt.receipt_json.contains(salt_hex));
        let ledger_payload: String = conn
            .query_row(
                "SELECT payload_json FROM audit_ledger WHERE entity_id = ?1",
                [&receipt.seal_id],
                |r| r.get(0),
            )
            .expect("ledger row");
        assert!(!ledger_payload.contains(salt_hex));

        // 2. Submunicipal neighborhood forces should_blind = true even when protective_mode = false
        let msg_v2_sub = temporal_vault_sealing_message_v2(
            &ev_sha,
            Some("br-pe-recife-ibura"),
            "saneamento",
            "nonce-v2-2",
            false,
        );
        let sig_sub = hex::encode(sk.sign(msg_v2_sub.as_bytes()).to_bytes());
        let sub_receipt = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: ev_sha,
                territory_id: Some(String::from("br-pe-recife-ibura")),
                category: String::from("saneamento"),
                sealing_pubkey_hex: pk_hex,
                sealing_signature_hex: sig_sub,
                nonce: String::from("nonce-v2-2"),
                protective_mode: false,
            },
        )
        .expect("submunicipal seal");
        assert!(sub_receipt.blinded);
        assert!(sub_receipt.territory_id.is_none());
        assert!(sub_receipt.seal_salt_hex.is_some());
    }

    #[test]
    fn vault_rejects_local_self_anchor_and_tampered_sealing_signature_on_read() {
        let mut conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '{}', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("ter");
        conn.execute(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES ('br-pe-recife', 'populacao_total', 15000000000, 'hab', 2025, 'ibge', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("pop");

        let kp = HybridKeypair::from_seed_material("vault-anchor-test-seed").expect("kp");
        let sk = SigningKey::from_bytes(&[66_u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let ev_sha = "f".repeat(64);
        let msg = temporal_vault_sealing_message_v2(
            &ev_sha,
            Some("br-pe-recife"),
            "saude",
            "nonce-local-anchor",
            false,
        );
        let sig_hex = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
        let rec = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: ev_sha,
                territory_id: Some(String::from("br-pe-recife")),
                category: String::from("saude"),
                sealing_pubkey_hex: pk_hex,
                sealing_signature_hex: sig_hex,
                nonce: String::from("nonce-local-anchor"),
                protective_mode: false,
            },
        )
        .expect("seal");

        // 1. Local jsonl:/file: self-attestation anchor MUST NOT set externally_anchored = true
        let _cp_local = create_signed_checkpoint(
            &conn,
            Some("jsonl:/app/data/merkle_anchors.jsonl"),
            Some(&kp),
            None,
        )
        .expect("local cp");
        let ver_local = verify_temporal_vault_seal(&conn, &kp, &rec.seal_id).expect("verify local");
        assert!(ver_local.valid);
        assert!(
            !ver_local.externally_anchored,
            "local jsonl self-attestation must NOT count as externally_anchored"
        );

        // 2. Real external TSA/OTS anchor sets externally_anchored = true
        let msg2 = temporal_vault_sealing_message_v2(
            &"e".repeat(64),
            Some("br-pe-recife"),
            "saude",
            "nonce-tsa-anchor",
            false,
        );
        let sig2_hex = hex::encode(sk.sign(msg2.as_bytes()).to_bytes());
        let rec2 = seal_temporal_vault_evidence(
            &mut conn,
            &kp,
            &SealVaultInput {
                evidence_sha256: "e".repeat(64),
                territory_id: Some(String::from("br-pe-recife")),
                category: String::from("saude"),
                sealing_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
                sealing_signature_hex: sig2_hex,
                nonce: String::from("nonce-tsa-anchor"),
                protective_mode: false,
            },
        )
        .expect("seal 2");
        let _cp_tsa = create_signed_checkpoint(
            &conn,
            Some("tsa:https://tsa.iti.br/icp-brasil/12345"),
            Some(&kp),
            None,
        )
        .expect("tsa cp");
        let ver_tsa = verify_temporal_vault_seal(&conn, &kp, &rec2.seal_id).expect("verify tsa");
        assert!(ver_tsa.externally_anchored);

        // 3. WORM triggers block normal UPDATE/DELETE; simulating out-of-band disk corruption
        // (dropping triggers in isolated test) still fails author signature verification on read.
        assert!(
            conn.execute(
                "UPDATE temporal_vault_seals SET sealing_signature_hex = ?1 WHERE id = ?2",
                params![ "11".repeat(64), rec.seal_id ],
            )
            .is_err(),
            "WORM trigger must block UPDATE on temporal_vault_seals"
        );
        assert!(
            conn.execute(
                "DELETE FROM temporal_vault_seals WHERE id = ?1",
                params![rec.seal_id],
            )
            .is_err(),
            "WORM trigger must block DELETE on temporal_vault_seals"
        );
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_temporal_vault_seals_no_update;")
            .expect("drop trigger in isolated test to simulate physical file corruption");

        let forged_sig = "11".repeat(64);
        let mut parsed: Value = serde_json::from_str(&rec.receipt_json).expect("json");
        parsed["payload"]["sealing_signature_hex"] = Value::String(forged_sig.clone());
        let new_sha = sha256_hex(canonical_json(&parsed["payload"]).as_bytes());
        parsed["receipt_sha256"] = Value::String(new_sha.clone());
        let new_pqc = kp
            .sign(vault_receipt_signing_message(&rec.seal_id, &new_sha).as_bytes())
            .expect("sign");
        parsed["pqc_signature"] = serde_json::to_value(new_pqc).expect("val");
        conn.execute(
            "UPDATE temporal_vault_seals SET sealing_signature_hex = ?1, receipt_json = ?2, receipt_sha256 = ?3 WHERE id = ?4",
            params![forged_sig, canonical_json(&parsed), new_sha, rec.seal_id],
        )
        .expect("forge row");
        let ver_forged = verify_temporal_vault_seal(&conn, &kp, &rec.seal_id).expect("verify forged");
        assert!(
            !ver_forged.valid,
            "tampered sealing_signature_hex must fail verification even with valid server PQC signature"
        );
    }
}
