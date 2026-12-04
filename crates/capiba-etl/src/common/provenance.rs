//! Tipos e helpers padronizados de proveniência oficial (`territory_data_provenance`)
//! e relatório de sincronização do Eixo B.

use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::territory_repo::upsert_data_provenance;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub enum OfficialFetchOutcome<T> {
    Ingested {
        items: T,
        reference_year: Option<i64>,
        source_url: String,
        payload_sha256: String,
        detail: String,
    },
    EntityOmissionVerified {
        reference_year: Option<i64>,
        source_url: String,
        payload_sha256: String,
        detail: String,
    },
    SourceUnavailable {
        source_url: String,
        detail: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn record_outcome_provenance<T, F>(
    tx: &Connection,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    outcome: &OfficialFetchOutcome<T>,
    count_fn: F,
    checked_at: &str,
) -> StoreResult<()>
where
    F: FnOnce(&T) -> i64,
{
    match outcome {
        OfficialFetchOutcome::Ingested {
            items,
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => upsert_data_provenance(
            tx,
            territory_id,
            axis_code,
            source_code,
            source_label,
            "ingested",
            *reference_year,
            count_fn(items),
            Some(source_url.as_str()),
            Some(payload_sha256.as_str()),
            detail,
            checked_at,
        ),
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => upsert_data_provenance(
            tx,
            territory_id,
            axis_code,
            source_code,
            source_label,
            "entity_omission_verified",
            *reference_year,
            0,
            Some(source_url.as_str()),
            Some(payload_sha256.as_str()),
            detail,
            checked_at,
        ),
        OfficialFetchOutcome::SourceUnavailable { source_url, detail } => upsert_data_provenance(
            tx,
            territory_id,
            axis_code,
            source_code,
            source_label,
            "source_unavailable",
            None,
            0,
            Some(source_url.as_str()),
            None,
            detail,
            checked_at,
        ),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxisBSyncReport {
    pub source_code: String,
    pub source_label: String,
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub reference_year: Option<i64>,
    pub uf_filter: Option<String>,
    pub records_read: usize,
    pub facilities_upserted: usize,
    pub authorities_upserted: usize,
    pub community_orgs_upserted: usize,
    pub bairro_matches: usize,
    pub municipalities_ingested: usize,
    pub municipalities_omission_verified: usize,
    pub municipalities_unavailable: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchImportReport {
    pub source_code: String,
    pub rows_read: usize,
    pub rows_imported: usize,
    pub territories_touched: usize,
    pub file_sha256: String,
}
