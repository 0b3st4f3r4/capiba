#![forbid(unsafe_code)]

//! Error types for the Stochological Lakehouse (`capiba-lakehouse`).

use capiba_core::privacy::PrivacyViolation;
use capiba_store::error::StoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LakehouseError {
    #[error("erro de I/O no lakehouse: {0}")]
    Io(#[from] std::io::Error),

    #[error("erro de serialização JSON: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("violação de integridade SHA-256: {0}")]
    IntegrityMismatch(String),

    #[error("incompatibilidade de EmbeddingSpec: {0}")]
    EmbeddingSpecMismatch(String),

    #[error("guardrail ECA/LGPD bloqueou conteúdo para vetorização: {}", .0.detail())]
    Privacy(PrivacyViolation),

    #[error("intervalo de bytes inválido: {0}")]
    InvalidRange(String),

    #[error("recurso não encontrado no lakehouse: {0}")]
    NotFound(String),

    #[error("requisição inválida no lakehouse: {0}")]
    BadRequest(String),

    #[error("falha HTTP de embedding: {0}")]
    Http(String),

    #[error("erro de repositório SQL: {0}")]
    Store(#[from] StoreError),
}

impl From<PrivacyViolation> for LakehouseError {
    fn from(v: PrivacyViolation) -> Self {
        Self::Privacy(v)
    }
}

pub type LakehouseResult<T> = Result<T, LakehouseError>;
