//! Tipos e helpers padronizados de proveniência oficial (`territory_data_provenance`)
//! e relatório de sincronização do Eixo B.

#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::SqlExec;
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_with_meta_db,
};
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
    MeasuredZero {
        reference_year: Option<i64>,
        source_url: String,
        payload_sha256: String,
        detail: String,
    },
    Inapplicable {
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
pub fn record_outcome_provenance_db<T, F>(
    db: &impl SqlExec,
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
    record_outcome_provenance_with_meta_db(
        db,
        territory_id,
        axis_code,
        source_code,
        source_label,
        outcome,
        count_fn,
        checked_at,
        &ProvenanceMeta::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn record_outcome_provenance_with_meta_db<T, F>(
    db: &impl SqlExec,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    outcome: &OfficialFetchOutcome<T>,
    count_fn: F,
    checked_at: &str,
    meta: &ProvenanceMeta<'_>,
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
        } => upsert_data_provenance_with_meta_db(
            db,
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
            meta,
        ),
        OfficialFetchOutcome::MeasuredZero {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => upsert_data_provenance_with_meta_db(
            db,
            territory_id,
            axis_code,
            source_code,
            source_label,
            "measured_zero",
            *reference_year,
            0,
            Some(source_url.as_str()),
            Some(payload_sha256.as_str()),
            detail,
            checked_at,
            meta,
        ),
        OfficialFetchOutcome::Inapplicable {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => upsert_data_provenance_with_meta_db(
            db,
            territory_id,
            axis_code,
            source_code,
            source_label,
            "inapplicable",
            *reference_year,
            0,
            Some(source_url.as_str()),
            Some(payload_sha256.as_str()),
            detail,
            checked_at,
            meta,
        ),
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => upsert_data_provenance_with_meta_db(
            db,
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
            meta,
        ),
        OfficialFetchOutcome::SourceUnavailable { source_url, detail } => {
            upsert_data_provenance_with_meta_db(
                db,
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
                meta,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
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
    record_outcome_provenance_db(
        &SqliteConnRef(tx),
        territory_id,
        axis_code,
        source_code,
        source_label,
        outcome,
        count_fn,
        checked_at,
    )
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
    #[serde(default)]
    pub municipalities_measured_zero: usize,
    #[serde(default)]
    pub municipalities_inapplicable: usize,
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

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use capiba_store::db::{init_schema, open_connection};
    use capiba_store::ledger_repo::utc_now_iso;
    use capiba_store::territory_repo::get_territory_provenance;

    use super::*;

    #[test]
    fn record_outcome_provenance_persists_measured_zero_and_inapplicable() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("init schema");
        let now = utc_now_iso();
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-df-brasilia', NULL, 'municipality', 'Brasília', '5300108', ?1)",
            [&now],
        )
        .expect("insert territory");

        let zero_out: OfficialFetchOutcome<Vec<i32>> = OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2024),
            source_url: String::from("https://api.transferegov.gestao.gov.br/test"),
            payload_sha256: String::from("deadbeef"),
            detail: String::from("0 registros no retorno HTTP 200"),
        };
        record_outcome_provenance(
            &conn,
            "br-df-brasilia",
            "A",
            "parliamentary_amendments",
            "Emendas",
            &zero_out,
            |v| v.len() as i64,
            &now,
        )
        .expect("record measured_zero");

        let inapp_out: OfficialFetchOutcome<Vec<i32>> = OfficialFetchOutcome::Inapplicable {
            reference_year: None,
            source_url: String::from("https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca"),
            payload_sha256: String::from("cafebabe"),
            detail: String::from("DF sem esfera municipal"),
        };
        record_outcome_provenance(
            &conn,
            "br-df-brasilia",
            "A",
            "siconfi_loa",
            "SICONFI",
            &inapp_out,
            |v| v.len() as i64,
            &now,
        )
        .expect("record inapplicable");

        let prov = get_territory_provenance(&conn, "br-df-brasilia").expect("get prov");
        let emendas = prov
            .sources
            .iter()
            .find(|s| s.source_code == "parliamentary_amendments")
            .expect("emendas row");
        assert_eq!(emendas.status, "measured_zero");
        assert_eq!(emendas.records_count, 0);

        let siconfi = prov
            .sources
            .iter()
            .find(|s| s.source_code == "siconfi_loa")
            .expect("siconfi row");
        assert_eq!(siconfi.status, "inapplicable");
        assert_eq!(siconfi.records_count, 0);
    }
}
