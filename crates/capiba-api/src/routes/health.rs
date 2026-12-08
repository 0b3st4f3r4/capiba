#![forbid(unsafe_code)]

//! Server health, hybrid PQC public key (`ed25519+ml-dsa-65`), and LOA macro-domain routes.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use capiba_store::pqc::HybridPublicKeyInfo;
use capiba_store::territory_repo::PolicyDomainOut;
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::state::AppState;

/// Lightweight liveness probe without database or disk I/O (`/livez`).
pub async fn livez_handler() -> Json<Value> {
    Json(json!({
        "status": "alive",
        "engine": "capiba-rust",
    }))
}

/// Fail-closed readiness probe (`/readyz`): returns `503 Service Unavailable` when draining
/// or when the OLTP ledger health check fails or reports tampering.
pub async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if state.is_draining() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "draining",
                "ready": false,
            })),
        );
    }

    match state.oltp.health_check().await {
        Ok(health) if health.ledger_valid => (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "ready": true,
                "oltp_backend": health.backend.as_str(),
                "custody_backend": state.custody_ledger.backend_name(),
                "ledger_valid": true,
            })),
        ),
        Ok(health) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "ready": false,
                "oltp_backend": health.backend.as_str(),
                "custody_backend": state.custody_ledger.backend_name(),
                "ledger_valid": false,
                "ledger_error": health.ledger_error,
            })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "unavailable",
                "ready": false,
                "error": err.to_string(),
            })),
        ),
    }
}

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
    let items = state.oltp.list_policy_domains().await?;
    Ok(Json(items))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use capiba_etl::run_offline_fixture;
    use std::path::PathBuf;
    use tower::ServiceExt;

    #[tokio::test]
    async fn livez_and_readyz_reflect_runtime_and_drain_state() {
        let tmp = std::env::temp_dir().join(format!("capiba_probes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("probes.db");
        let static_dir = tmp.join("static");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        run_offline_fixture(&db_path, &static_dir).expect("fixture");

        let state = AppState::new(
            db_path,
            static_dir,
            web_dir,
            String::from("probes-salt-1234567890"),
            "probes-seed-1234567890",
        )
        .expect("state");
        let app = crate::create_router(state.clone());

        let live_resp = app
            .clone()
            .oneshot(Request::get("/livez").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(live_resp.status(), StatusCode::OK);

        let ready_resp = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);

        state.begin_draining();
        let drain_resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(drain_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
