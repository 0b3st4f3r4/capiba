//! Unified error types for the persistence and domain layer (`capiba-store`).

use capiba_core::cpf::IdentityError;
use capiba_core::geo::GeoError;
use capiba_core::privacy::PrivacyViolation;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{}", .0.detail())]
    Privacy(PrivacyViolation),

    #[error("{}", .0.message())]
    Identity(IdentityError),

    #[error("{}", .0.message())]
    Geo(GeoError),

    #[error("{message}")]
    Auth { status: u16, message: String },

    #[error("{detail}")]
    TerritoryNotEligible {
        detail: String,
        home_territory_id: String,
        home_rpa_id: Option<String>,
        target_territory_id: String,
    },

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Conflict(String),

    #[cfg(feature = "sqlite")]
    #[error("erro interno de banco de dados: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("erro interno de banco de dados: {0}")]
    Database(String),

    #[error("erro criptográfico: {0}")]
    Crypto(String),

    #[error("erro de serialização JSON: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl From<PrivacyViolation> for StoreError {
    fn from(v: PrivacyViolation) -> Self {
        Self::Privacy(v)
    }
}

impl From<IdentityError> for StoreError {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}

impl From<GeoError> for StoreError {
    fn from(e: GeoError) -> Self {
        Self::Geo(e)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;
