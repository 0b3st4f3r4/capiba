#![forbid(unsafe_code)]

//! Standardized mapping from domain errors (`StoreError`) to HTTP JSON responses,
//! preserving semantic status codes (e.g., `422` ECA/LGPD and `403` territorial eligibility).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use capiba_federation::{CustodyError, FederationError};
use capiba_store::error::StoreError;
use serde_json::json;

pub struct ApiError(pub StoreError);

pub type ApiResult<T> = Result<T, ApiError>;

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        Self(e)
    }
}

pub fn federation_err_to_store(e: FederationError) -> StoreError {
    match e {
        FederationError::MalformedSignature | FederationError::PqcVerification(_) => {
            StoreError::Auth {
                status: 401,
                message: e.to_string(),
            }
        }
        FederationError::NonceReplayRejected(_)
        | FederationError::HyParViewConflict(_)
        | FederationError::Custody(CustodyError::ReplayRejected(_)) => {
            StoreError::Conflict(e.to_string())
        }
        FederationError::InvalidEncoding(_)
        | FederationError::ProtocolInvariant(_)
        | FederationError::LeaseViolation(_)
        | FederationError::InvalidConfiguration(_)
        | FederationError::InvalidCueEncoding(_)
        | FederationError::Serialization(_) => StoreError::BadRequest(e.to_string()),
        other => StoreError::Crypto(other.to_string()),
    }
}

impl From<FederationError> for ApiError {
    fn from(e: FederationError) -> Self {
        Self(federation_err_to_store(e))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self.0 {
            StoreError::Privacy(v) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "detail": v.detail(),
                    "reasons": v.reasons,
                    "requires_official_redirect": v.requires_official_redirect,
                    "guidance": v.guidance,
                })),
            )
                .into_response(),
            StoreError::TerritoryNotEligible {
                detail,
                home_territory_id,
                home_rpa_id,
                target_territory_id,
            } => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "detail": detail,
                    "code": "territory_not_eligible",
                    "home_territory_id": home_territory_id,
                    "home_rpa_id": home_rpa_id,
                    "target_territory_id": target_territory_id,
                })),
            )
                .into_response(),
            StoreError::Auth { status, message } => {
                let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED);
                (sc, Json(json!({ "detail": message }))).into_response()
            }
            StoreError::Identity(e) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "detail": e.message() })),
            )
                .into_response(),
            StoreError::Geo(e) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "detail": e.message() })),
            )
                .into_response(),
            StoreError::NotFound(m) => {
                (StatusCode::NOT_FOUND, Json(json!({ "detail": m }))).into_response()
            }
            StoreError::BadRequest(m) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "detail": m }))).into_response()
            }
            StoreError::Conflict(m) => {
                (StatusCode::CONFLICT, Json(json!({ "detail": m }))).into_response()
            }
            #[cfg(feature = "sqlite")]
            StoreError::Db(e) => {
                tracing::error!(error = %e, "Erro interno SQLite");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": "Erro interno de banco de dados." })),
                )
                    .into_response()
            }
            StoreError::Database(m) => {
                tracing::error!(error = %m, "Erro interno de banco de dados");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": "Erro interno de banco de dados." })),
                )
                    .into_response()
            }
            StoreError::Crypto(m) => {
                tracing::error!(error = %m, "Erro interno de processamento criptográfico");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": "Erro interno de processamento criptográfico." })),
                )
                    .into_response()
            }
            StoreError::Serialization(e) => {
                tracing::error!(error = %e, "Erro interno de serialização JSON");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": "Erro interno de serialização." })),
                )
                    .into_response()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn internal_errors_are_redacted_in_http_500_responses() {
        let cases = [
            StoreError::Database(String::from(
                "PostgreSQL (pool): connection refused to 10.0.0.12:5432 secret_db",
            )),
            StoreError::Crypto(String::from("internal seed panic detail xyz123")),
            StoreError::Serialization(serde_json::from_str::<serde_json::Value>("{bad").unwrap_err()),
        ];
        for err in cases {
            let resp = ApiError(err).into_response();
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = to_bytes(resp.into_body(), 4096).await.unwrap();
            let text = String::from_utf8_lossy(&body);
            assert!(!text.contains("10.0.0.12"));
            assert!(!text.contains("secret_db"));
            assert!(!text.contains("xyz123"));
            assert!(!text.contains("EOF while parsing"));
        }
    }
}
