#![forbid(unsafe_code)]

//! Mapeamento padronizado de erros de domínio (`StoreError`) para respostas HTTP JSON,
//! preservando códigos semânticos (ex.: `422` ECA/LGPD e `403` elegibilidade territorial).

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
            StoreError::Db(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("Erro de banco de dados: {e}") })),
            )
                .into_response(),
            StoreError::Crypto(m) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": m })),
            )
                .into_response(),
            StoreError::Serialization(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("Erro de serialização JSON: {e}") })),
            )
                .into_response(),
        }
    }
}
