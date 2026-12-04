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
use capiba_store::vault_repo::{
    SealVaultInput, VaultSealReceiptOut, VaultVerificationOut, seal_temporal_vault_evidence,
    verify_temporal_vault_seal,
};

use crate::dto::SealVaultReq;
use crate::error::ApiResult;
use crate::state::{AppState, run_db};

/// `POST /api/vault/seal`: sela hash SHA-256 de evidência no Cofre Temporal Anti-Retaliação
/// sem login cidadão e sem PII, espelhando o digest do recibo na fita bitemporal `CustodyLedger`.
pub async fn seal_vault_handler(
    State(state): State<AppState>,
    Json(body): Json<SealVaultReq>,
) -> ApiResult<(StatusCode, Json<VaultSealReceiptOut>)> {
    let kp = Arc::clone(&state.keypair);
    let federation = Arc::clone(&state.federation);
    let input = SealVaultInput {
        evidence_sha256: body.evidence_sha256,
        territory_id: body.territory_id,
        category: body.category,
        sealing_pubkey_hex: body.sealing_pubkey_hex,
        sealing_signature_hex: body.sealing_signature_hex,
        nonce: body.nonce,
    };

    let receipt = run_db(&state, move |conn| {
        let receipt = seal_temporal_vault_evidence(conn, kp.as_ref(), &input)?;
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let custody_payload = format!(
            "capiba:vault-custody:v1|seal_id={}|evidence_sha256={}|receipt_sha256={}|ledger_seq={}",
            receipt.seal_id, receipt.evidence_sha256, receipt.receipt_sha256, receipt.ledger_seq,
        );
        let rt = federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
        rt.custody_ledger
            .append_control(now_ts, now_ts, custody_payload.as_bytes())
            .map_err(|e| {
                StoreError::Crypto(format!(
                    "Falha ao espelhar recibo do cofre no CustodyLedger: {e}"
                ))
            })?;
        Ok(receipt)
    })
    .await?;

    Ok((StatusCode::CREATED, Json(receipt)))
}

/// `GET /api/vault/verify/{seal_id}`: verifica a integridade do recibo do cofre temporal,
/// assinatura PQC híbrida (`ed25519+ml-dsa-65`) e âncora no `audit_ledger`.
pub async fn verify_vault_handler(
    State(state): State<AppState>,
    AxumPath(seal_id): AxumPath<String>,
) -> ApiResult<Json<VaultVerificationOut>> {
    let kp = Arc::clone(&state.keypair);
    let verification =
        run_db(&state, move |conn| verify_temporal_vault_seal(conn, kp.as_ref(), &seal_id)).await?;
    Ok(Json(verification))
}
