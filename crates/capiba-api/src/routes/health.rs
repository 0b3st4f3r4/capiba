#![forbid(unsafe_code)]

//! Rotas de saúde do servidor, chave pública PQC (`ed25519+ml-dsa-65`) e macrocampos LOA.

use axum::Json;
use axum::extract::State;
use capiba_store::pqc::HybridPublicKeyInfo;
use capiba_store::territory_repo::{PolicyDomainOut, list_domains};
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::state::{AppState, run_db};

pub async fn health_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let db_str = state.db_path.display().to_string();
    let health = state.oltp.health_check().await?;
    Ok(Json(json!({
        "status": if health.ledger_valid { "ok" } else { "degraded" },
        "engine": "capiba-rust",
        "oltp_backend": health.backend.as_str(),
        "signature_scheme": state.keypair.public_key_info().signature_scheme,
        "db_path": db_str,
        "municipalities_catalog_count": health.municipalities_catalog_count,
        "active_municipalities_count": health.active_municipalities_count,
        "ledger_valid": health.ledger_valid,
        "ledger_entries": health.ledger_entries,
        "ledger_delta_checked": health.ledger_delta_checked,
        "ledger_verify_mode": health.ledger_verify_mode,
        "ledger_error": health.ledger_error,
    })))
}

pub async fn crypto_public_key_handler(
    State(state): State<AppState>,
) -> Json<HybridPublicKeyInfo> {
    Json(state.keypair.public_key_info())
}

pub async fn list_domains_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<PolicyDomainOut>>> {
    let items = run_db(&state, |conn| list_domains(conn)).await?;
    Ok(Json(items))
}
