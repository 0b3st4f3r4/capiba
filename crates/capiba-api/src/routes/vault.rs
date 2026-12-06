#![forbid(unsafe_code)]

//! Rotas do Cofre Temporal Anti-Retaliação (`temporal_vault_seals`):
//! selagem anônima de hash SHA-256 de evidências (ZERO login, ZERO PII, ZERO conteúdo de arquivo)
//! com espelhamento bitemporal em `CustodyLedger` e verificação criptográfica PQC.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use capiba_store::error::StoreError;
use capiba_store::vault_repo::SealVaultInput;
use serde::Deserialize;
use serde_json::Value;

use crate::dto::SealVaultReq;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct SealVaultApiReq {
    #[serde(flatten)]
    pub inner: SealVaultReq,
    #[serde(default)]
    pub valid_ts: Option<u64>,
}

/// `POST /api/vault/seal`: sela hash SHA-256 de evidência no Cofre Temporal Anti-Retaliação
/// sem login cidadão e sem PII, espelhando o digest do recibo na fita bitemporal `CustodyLedger`.
pub async fn seal_vault_handler(
    State(state): State<AppState>,
    Json(req): Json<SealVaultApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let eff_valid_ts = req.valid_ts.unwrap_or(now_ts);
    if eff_valid_ts > now_ts {
        return Err(ApiError(StoreError::BadRequest(format!(
            "Violação bitemporal no cofre temporal: valid_ts ({eff_valid_ts}) > tx_ts ({now_ts})."
        ))));
    }

    let kp = Arc::clone(&state.keypair);
    let body = req.inner;
    let input = SealVaultInput {
        evidence_sha256: body.evidence_sha256,
        territory_id: body.territory_id,
        category: body.category,
        sealing_pubkey_hex: body.sealing_pubkey_hex,
        sealing_signature_hex: body.sealing_signature_hex,
        nonce: body.nonce,
    };

    let receipt = state
        .oltp
        .seal_temporal_vault_evidence(kp, &input)
        .await?;
    let custody_payload = format!(
        "capiba:vault-custody:v1|seal_id={}|evidence_sha256={}|receipt_sha256={}|ledger_seq={}",
        receipt.seal_id, receipt.evidence_sha256, receipt.receipt_sha256, receipt.ledger_seq,
    );
    let custody = Arc::clone(&state.custody_ledger);
    let seal_id_owned = receipt.seal_id.clone();
    let custody_rec = tokio::task::spawn_blocking(move || {
        custody.append_control_indexed_vault_seal(
            &seal_id_owned,
            eff_valid_ts,
            now_ts,
            custody_payload.as_bytes(),
        )
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?
    .map_err(|e| {
        ApiError(StoreError::Crypto(format!(
            "Falha ao espelhar recibo do cofre no CustodyLedger: {e}"
        )))
    })?;

    let mut out = serde_json::to_value(&receipt)
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro ao serializar recibo: {e}"))))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert(String::from("custody_seq"), Value::from(custody_rec.seq));
        obj.insert(String::from("valid_ts"), Value::from(custody_rec.valid_ts));
        obj.insert(String::from("tx_ts"), Value::from(custody_rec.tx_ts));
    }

    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET /api/vault/verify/{seal_id}`: verifica a integridade do recibo do cofre temporal,
/// assinatura PQC híbrida (`ed25519+ml-dsa-65`), âncora no `audit_ledger` e espelhamento no `CustodyLedger`.
pub async fn verify_vault_handler(
    State(state): State<AppState>,
    AxumPath(seal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let verification = state
        .oltp
        .verify_temporal_vault_seal(kp, &seal_id)
        .await?;

    let expected_payload = format!(
        "capiba:vault-custody:v1|seal_id={}|evidence_sha256={}|receipt_sha256={}|ledger_seq={}",
        verification.seal_id,
        verification.evidence_sha256,
        verification.receipt_sha256,
        verification.ledger_seq,
    );
    let custody = Arc::clone(&state.custody_ledger);
    let seal_id_owned = verification.seal_id.clone();
    let custody_match = tokio::task::spawn_blocking(move || -> Option<(u64, u64, u64)> {
        if let Ok(Some(rec)) = custody.lookup_vault_seal_record(&seal_id_owned)
            && rec.payload == expected_payload.as_bytes()
        {
            return Some((rec.seq, rec.valid_ts, rec.tx_ts));
        }
        if let Ok(heads) = custody.heads() {
            let start = heads.control_active_seq.saturating_sub(2047).max(1);
            for seq in (start..=heads.control_active_seq).rev() {
                if let Ok(rec) = custody.read_control(seq)
                    && rec.payload == expected_payload.as_bytes()
                {
                    return Some((rec.seq, rec.valid_ts, rec.tx_ts));
                }
            }
        }
        None
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?;

    let mut out = serde_json::to_value(&verification)
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro ao serializar verificação: {e}"))))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert(String::from("custody_mirrored"), Value::from(custody_match.is_some()));
        if let Some((seq, vts, tts)) = custody_match {
            obj.insert(String::from("custody_seq"), Value::from(seq));
            obj.insert(String::from("custody_valid_ts"), Value::from(vts));
            obj.insert(String::from("custody_tx_ts"), Value::from(tts));
        }
    }

    Ok(Json(out))
}
