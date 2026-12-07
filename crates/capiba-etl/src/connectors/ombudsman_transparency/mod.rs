//! Official Axis F transparency connectors — CGU Fala.BR Ombudsman/LAI and OKBR Querido Diário.
//!
//! Strict Zero-PII & Zero Synthetic Data:
//! - Fala.BR streams `esfera == "Municipal"` rows and LAI records in memory, discarding free-text
//!   and personal fields before aggregating numeric metrics and censored-queue counts.
//! - Querido Diário validates official municipal gazette URLs via `is_official_brazilian_domain`.

mod csv_stream;
mod falabr_lai;
mod falabr_ombudsman;
mod querido_diario;
mod querido_diario_gazettes;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};

pub use falabr_lai::{FalabrLaiSyncReport, sync_falabr_lai_db};
#[allow(unused_imports)]
pub(crate) use falabr_lai::{
    FalabrLaiAgg, persist_falabr_lai_db, stream_parse_falabr_lai_csv,
};
pub use falabr_ombudsman::{FalabrOuvidoriasReport, sync_falabr_ouvidorias_db};
#[allow(unused_imports)]
pub(crate) use falabr_ombudsman::{
    FalabrMunYearAgg, persist_falabr_aggregations_db, persist_falabr_aggregations_with_scope_db,
    stream_parse_falabr_csv, stream_parse_falabr_csv_with_adherence,
    stream_parse_falabr_csv_with_adherence_and_unattributed,
};
pub use querido_diario::{QueridoDiarioSyncReport, sync_querido_diario_db};
#[allow(unused_imports)]
pub(crate) use querido_diario::{
    QueridoDiarioCity, parse_querido_diario_cities, persist_querido_diario_db,
};
pub use querido_diario_gazettes::{QdGazettesSyncReport, sync_querido_diario_gazettes_db};
#[allow(unused_imports)]
pub(crate) use querido_diario_gazettes::{
    QdGazettesArchiveResult, archive_querido_diario_gazettes_to_bronze,
};

pub const FALABR_OUVIDORIA_ZIP_URL: &str =
    "https://dadosabertos-download.cgu.gov.br/e-Ouv/manifestacoes-ouvidoria.zip";
pub const FALABR_LAI_BASE_URL: &str =
    "https://dadosabertos-download.cgu.gov.br/FalaBR/Arquivos_FalaBR_Filtrado";
pub const DEFAULT_FALABR_LAI_YEARS: &[i64] = &[2025, 2026];
pub const QUERIDO_DIARIO_CITIES_URL: &str = "https://api.queridodiario.org.br/cities";
pub const QUERIDO_DIARIO_GAZETTES_URL: &str = "https://api.queridodiario.org.br/gazettes";
pub const MAX_GAZETTES_PER_MUN: usize = 5;
pub const MAX_BYTES_PER_ITEM: usize = 65_536;

pub(super) const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

/// Extracts a 4-digit year (2000..=2100) from a `dd/mm/yyyy` or `yyyy-mm-dd` string,
/// falling back to `fallback_year` if parsing fails.
pub(super) fn extract_year_from_date_or_name(
    raw_date: &str,
    fallback_year: Option<i64>,
) -> Option<i64> {
    let trimmed = raw_date.trim();
    if trimmed.len() >= 10 {
        // dd/mm/yyyy
        if let Some(yr_part) = trimmed.get(6..10)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(yr) = yr_part.parse::<i64>()
            && (2000..=2100).contains(&yr)
        {
            return Some(yr);
        }
        // yyyy-mm-dd
        if let Some(yr_part) = trimmed.get(0..4)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(yr) = yr_part.parse::<i64>()
            && (2000..=2100).contains(&yr)
        {
            return Some(yr);
        }
    }
    fallback_year
}

/// Scans a filename for a 4-digit year in `2010..=2050`.
pub(super) fn extract_year_from_filename(name: &str) -> Option<i64> {
    for w in name.as_bytes().windows(4) {
        if w.iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(w)
            && let Ok(yr) = s.parse::<i64>()
            && (2010..=2050).contains(&yr)
        {
            return Some(yr);
        }
    }
    None
}

/// Loads a `(normalized_name, uf_upper) -> territory_id` map for municipalities,
/// optionally scoped to a single UF.
pub(super) fn load_mun_lookup_by_name_uf_scoped(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<HashMap<(String, String), String>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT id, name, parent_id FROM territories WHERE level = 'municipality' AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, name, parent_id FROM territories WHERE level = 'municipality'",
            &[],
        )?
    };
    let mut map = HashMap::with_capacity(rows.len() * 2);
    for r in rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let parent_id = r.get_opt_string(2)?.unwrap_or_default();
        let uf_from_parent = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_ascii_uppercase();
        if uf_from_parent.len() == 2 {
            map.insert((normalize_pt_ascii(&name), uf_from_parent), tid.clone());
        }
    }
    Ok(map)
}

/// Loads municipality territory IDs with known Fala.BR adherence from authority channels
/// and historical provenance records for `source_code`.
pub(super) fn load_adherent_tids_for_falabr(
    db: &CivicSqlDb,
    source_code: &str,
) -> StoreResult<HashSet<String>> {
    let mut set = HashSet::new();
    for r in db.query_rows(
        "SELECT DISTINCT at.territory_id
         FROM authority_territories at
         JOIN authority_units au ON au.id = at.authority_unit_id
         WHERE au.scope_level = 'municipal'
           AND lower(COALESCE(au.official_channels_json, '')) LIKE '%falabr.cgu.gov.br%'",
        &[],
    )? {
        if let Ok(tid) = r.get_string(0) {
            set.insert(tid);
        }
    }
    for r in db.query_rows(
        "SELECT territory_id FROM territory_data_provenance
         WHERE source_code = ?1
           AND status IN ('ingested', 'measured_zero')",
        &[SqlParam::from(source_code)],
    )? {
        if let Ok(tid) = r.get_string(0) {
            set.insert(tid);
        }
    }
    Ok(set)
}
