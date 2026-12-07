//! Database persistence and sync entrypoint for IBGE MUNIC 2023/2024.

use std::collections::BTreeMap;
use std::path::Path;

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::hash_multiple_files;
use crate::common::http::source_cache_dir;
use crate::common::xlsx::read_xlsx_named_sheets_from_path;
use crate::connectors::axis_c_common::{
    INDICATOR_UPSERT_SQL, load_mun_maps, resolve_cached_or_download,
};

use super::parse::{
    MunicPoint, parse_munic_council_quality, parse_munic_recursos_humanos, parse_munic_sheets,
};
use super::specs::{
    IBGE_MUNIC_2023_URL, IBGE_MUNIC_2024_URL, MUNIC_2023_COUNCIL_QUALITY_SPECS, MUNIC_2023_SPECS,
    MUNIC_2024_COUNCIL_QUALITY_SPECS, MUNIC_2024_SPECS, MunicSyncReport,
};

pub(crate) fn persist_munic_points_db(
    db: &CivicSqlDb,
    points: &[MunicPoint],
    payload_sha256: &str,
    uf_filter: Option<&str>,
    is_truncated: bool,
) -> StoreResult<(usize, usize)> {
    let (mun_by_ibge, _) = load_mun_maps(db, uf_filter)?;
    let now = utc_now_iso();
    let src_name = "IBGE — Pesquisa de Informações Básicas Municipais (MUNIC 2023/2024)";

    let mut counts_by_tid: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for pt in points {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            let Some(scaled) = checked_scale_metric_x10000(pt.value) else {
                continue;
            };
            let yr_str = pt.year.to_string();
            tx.execute(
                INDICATOR_UPSERT_SQL,
                &[
                    SqlParam::from(tid),
                    SqlParam::from(pt.metric_key),
                    SqlParam::Int(scaled),
                    SqlParam::from(pt.unit),
                    SqlParam::Int(pt.year),
                    SqlParam::from(src_name),
                    SqlParam::from(pt.source_url),
                    SqlParam::Int(0),
                    SqlParam::from(&yr_str),
                    SqlParam::from(&now),
                ],
            )?;
            indicators_upserted += 1;
            let entry = counts_by_tid.entry(tid.clone()).or_insert((0, pt.year));
            entry.0 += 1;
            entry.1 = entry.1.max(pt.year);
        }

        for (tid, (cnt, max_yr)) in &counts_by_tid {
            let period = max_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt),
                is_truncated,
                reference_period: Some(&period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "ibge_munic_capacidade",
                "IBGE MUNIC (2023/2024) — Capacidade Institucional Municipal",
                "ingested",
                Some(*max_yr),
                *cnt,
                Some(IBGE_MUNIC_2024_URL),
                Some(payload_sha256),
                &format!("{cnt} indicadores MUNIC 2023/2024 ingeridos (ref. até {max_yr})."),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((counts_by_tid.len(), indicators_upserted))
}

/// Synchronizes IBGE MUNIC 2023 and 2024 (prioritizing cache under `data/raw/ibge_munic/`).
pub async fn sync_ibge_munic_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<MunicSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "ibge_munic");
    let p2024 = cache_dir.join("Base_MUNIC_2024_20251107.xlsx");
    let p2023 = cache_dir.join("Base_MUNIC_2023.xlsx");

    let mut used_files = Vec::new();
    let mut all_points = Vec::new();
    let mut sheets_read = Vec::new();

    if let Ok(Some((path, _))) =
        resolve_cached_or_download(&p2024, &[IBGE_MUNIC_2024_URL], online, 120, true).await
    {
        let sheets = read_xlsx_named_sheets_from_path(
            &path,
            &[
                "Recursos humanos",
                "Governanca",
                "Informática e comunicação",
                "Transporte e mobilidade urbana",
                "Habitacao",
            ],
        )?;
        let (pts, s_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );
        all_points.extend(pts);
        all_points.extend(parse_munic_council_quality(
            &sheets,
            MUNIC_2024_COUNCIL_QUALITY_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
        ));
        all_points.extend(parse_munic_recursos_humanos(
            &sheets,
            2024,
            IBGE_MUNIC_2024_URL,
        ));
        sheets_read.extend(s_names);
        used_files.push(path);
    }

    if let Ok(Some((path, _))) =
        resolve_cached_or_download(&p2023, &[IBGE_MUNIC_2023_URL], online, 120, true).await
    {
        let sheets = read_xlsx_named_sheets_from_path(
            &path,
            &[
                "Recursos humanos",
                "Direitos Humanos",
                "Primeira Infância",
                "Assistência Social",
                "Segurança Alimentar",
                "Segurança Pública",
            ],
        )?;
        let (pts, s_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2023_SPECS,
            2023,
            IBGE_MUNIC_2023_URL,
            "munic_capacidade_social_dh_2023_pct",
        );
        all_points.extend(pts);
        all_points.extend(parse_munic_council_quality(
            &sheets,
            MUNIC_2023_COUNCIL_QUALITY_SPECS,
            2023,
            IBGE_MUNIC_2023_URL,
        ));
        all_points.extend(parse_munic_recursos_humanos(
            &sheets,
            2023,
            IBGE_MUNIC_2023_URL,
        ));
        sheets_read.extend(s_names);
        used_files.push(path);
    }

    if used_files.is_empty() || all_points.is_empty() {
        return Ok(MunicSyncReport {
            status: String::from("source_unavailable"),
            sheets_read,
            municipalities_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::from(
                "Planilhas IBGE MUNIC 2023/2024 ausentes no cache e indisponíveis online.",
            ),
        });
    }

    let payload_sha256 = hash_multiple_files(&used_files)?;
    let expected_sheets = MUNIC_2024_SPECS.len() + MUNIC_2023_SPECS.len();
    let is_truncated = sheets_read.len() < expected_sheets;
    let (muns_updated, indicators_upserted) =
        persist_munic_points_db(db, &all_points, &payload_sha256, uf_filter, is_truncated)?;

    Ok(MunicSyncReport {
        status: String::from("ingested"),
        sheets_read,
        municipalities_updated: muns_updated,
        indicators_upserted,
        payload_sha256: Some(payload_sha256),
        detail: format!(
            "IBGE MUNIC 2023/2024 ingerido: {indicators_upserted} indicadores em {muns_updated} municípios."
        ),
    })
}
