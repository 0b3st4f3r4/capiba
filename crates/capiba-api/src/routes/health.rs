#![forbid(unsafe_code)]

//! Rotas de saúde do servidor, chave pública PQC (`ed25519+ml-dsa-65`) e macrocampos LOA.

use axum::Json;
use axum::extract::State;
use capiba_store::ledger_repo::verify_chain;
use capiba_store::pqc::HybridPublicKeyInfo;
use capiba_store::territory_repo::{PolicyDomainOut, count_municipalities_catalog, list_domains};
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::state::{AppState, run_db};

pub async fn health_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let db_str = state.db_path.display().to_string();
    let (ver, catalog_cnt, active_mun_cnt) = run_db(&state, |conn| {
        let ver = verify_chain(conn)?;
        let catalog_cnt = count_municipalities_catalog(conn)?;
        let active_mun_cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM territories m
             WHERE m.level = 'municipality'
               AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)",
            [],
            |r| r.get(0),
        )?;
        Ok((ver, catalog_cnt, active_mun_cnt))
    })
    .await?;
    Ok(Json(json!({
        "status": if ver.valid { "ok" } else { "degraded" },
        "engine": "capiba-rust",
        "signature_scheme": state.keypair.public_key_info().signature_scheme,
        "db_path": db_str,
        "municipalities_catalog_count": catalog_cnt,
        "active_municipalities_count": active_mun_cnt,
        "ledger_valid": ver.valid,
        "ledger_entries": ver.checked_entries,
        "ledger_error": ver.error,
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
