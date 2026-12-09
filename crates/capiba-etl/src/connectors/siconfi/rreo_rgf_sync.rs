//! Batch synchronization for SICONFI RREO (Annexes 01, 02, 02 subfunctions, 07),
//! RGF (Annexes 01, 05), DCA (Annexes I-AB, I-E), delivery audit, and Treasury CKAN transfers.

use std::collections::HashMap;
use std::path::Path;

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::ProvenanceMeta;
use serde::{Deserialize, Serialize};

use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};

use super::dca::{
    SiconfiDcaAbMetrics, SiconfiLoaRow, fetch_siconfi_dca_ab_year_with_client,
    fetch_siconfi_dca_ie_year_with_client,
};
use super::extrato::{SiconfiExtratoSummary, fetch_siconfi_extrato_entregas};
use super::persist::{
    persist_siconfi_dca_ab_indicators_db, persist_siconfi_extrato_indicators_db,
    persist_siconfi_loa_rows_db, persist_siconfi_rgf_05_indicators_db,
    persist_siconfi_rgf_indicators_db, persist_siconfi_rreo_01_indicators_db,
    persist_siconfi_rreo_07_indicators_db, persist_siconfi_rreo_rows_db,
    persist_siconfi_rreo_subfunc_indicators_db, select_siconfi_municipality_targets,
};
use super::rreo_rgf_parse::{
    SiconfiRgfMetrics, SiconfiRreo01Summary, SiconfiRreo02SubfuncMetrics, SiconfiRreo07Summary,
    SiconfiRreoLoaRow, parse_siconfi_rgf_05_metrics, parse_siconfi_rgf_metrics,
    parse_siconfi_rreo_01_summary, parse_siconfi_rreo_02_rows, parse_siconfi_rreo_02_subfunctions,
    parse_siconfi_rreo_07_summary,
};
use super::treasury_transfers::{TesouroTransfersReport, sync_tesouro_transferencias_db};
use super::{
    DEFAULT_RREO_YEARS, SICONFI_RGF_BASE, SICONFI_RREO_BASE, current_utc_year,
    is_distrito_federal_ibge,
};

#[derive(Debug, Clone)]
pub struct RreoYearBundle {
    pub rows: Vec<SiconfiRreoLoaRow>,
    pub summary_01: Option<SiconfiRreo01Summary>,
    pub summary_07: Option<(SiconfiRreo07Summary, String)>,
    pub subfuncs: Option<SiconfiRreo02SubfuncMetrics>,
    pub source_url: String,
    pub payload_sha256: String,
    pub reference_period: String,
    pub is_provisional: bool,
}

type ExtratoYearTuple = (i64, SiconfiExtratoSummary, String);
type RreoWithDcaPayload = (
    Vec<RreoYearBundle>,
    Vec<(SiconfiDcaAbMetrics, String)>,
    Vec<(Vec<SiconfiLoaRow>, String)>,
    Vec<ExtratoYearTuple>,
);

struct MunicipalityRreoRgfFetchResult {
    tid: String,
    rreo_out: OfficialFetchOutcome<RreoWithDcaPayload>,
    rgf_out: OfficialFetchOutcome<Vec<SiconfiRgfMetrics>>,
    historical_rreo_payload: Option<RreoWithDcaPayload>,
    historical_rgf: Vec<(SiconfiRgfMetrics, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiconfiRreoBatchReport {
    pub years_requested: Vec<i64>,
    pub municipalities_checked: usize,
    pub rreo_municipalities_ingested: usize,
    pub rreo_municipalities_inapplicable: usize,
    pub rreo_municipalities_omission_verified: usize,
    pub rreo_municipalities_unavailable: usize,
    pub loa_rows_upserted: usize,
    pub rreo_01_indicators_upserted: usize,
    pub rgf_municipalities_ingested: usize,
    pub rgf_indicators_upserted: usize,
    pub transfers: TesouroTransfersReport,
}

async fn fetch_siconfi_rreo_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
    current_year: i64,
    extrato_opt: Option<&(SiconfiExtratoSummary, String, String)>,
) -> OfficialFetchOutcome<RreoYearBundle> {
    let default_url = format!(
        "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo=6&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2002&id_ente={ibge_code}"
    );
    if is_distrito_federal_ibge(ibge_code) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(year),
            source_url: default_url,
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RREO"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): ente federativo sem esfera municipal; RREO municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
    }

    let mut optimized_periods: Vec<i64> = Vec::new();
    let candidate_periods: &[i64] = if let Some((ext, ext_url, ext_hash)) = extrato_opt {
        match ext.latest_rreo_period {
            Some(p) => {
                optimized_periods.push(p);
                for fallback_p in [6, 5, 4, 3, 2, 1] {
                    if fallback_p != p && fallback_p < p {
                        optimized_periods.push(fallback_p);
                    }
                }
                &optimized_periods
            }
            None => {
                return OfficialFetchOutcome::EntityOmissionVerified {
                    reference_year: Some(year),
                    source_url: ext_url.clone(),
                    payload_sha256: ext_hash.clone(),
                    detail: format!(
                        "Omissão verificada via SICONFI extrato_entregas: Prefeitura sem RREO entregue em {year}."
                    ),
                };
            }
        }
    } else {
        &[6, 5, 4, 3, 2, 1]
    };
    let mut verified_empty: Option<(String, String)> = None;

    for &periodo in candidate_periods {
        let url_02 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2002&id_ente={ibge_code}"
        );
        let Ok((status_02, bytes_02)) = get_bytes_with_retry(client, &url_02, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status_02) {
            continue;
        }
        let Ok(rows) = parse_siconfi_rreo_02_rows(&bytes_02, year, periodo, current_year) else {
            continue;
        };
        if rows.is_empty() {
            verified_empty = Some((url_02, sha256_hex(&bytes_02)));
            continue;
        }

        let subfuncs = parse_siconfi_rreo_02_subfunctions(&bytes_02, year, periodo, current_year)
            .ok()
            .flatten();

        // Also query RREO-Anexo 01 and RREO-Anexo 07 for the same fiscal year/bimester.
        let url_01 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2001&id_ente={ibge_code}"
        );
        let mut combined = bytes_02;
        let summary_01 = match get_bytes_with_retry(client, &url_01, &[], 1).await {
            Ok((st, b1)) if (200..300).contains(&st) => {
                combined.extend_from_slice(&b1);
                parse_siconfi_rreo_01_summary(&b1, year, periodo, current_year)
                    .ok()
                    .flatten()
            }
            _ => None,
        };

        let url_07 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2007&id_ente={ibge_code}"
        );
        let summary_07 = match get_bytes_with_retry(client, &url_07, &[], 1).await {
            Ok((st, b7)) if (200..300).contains(&st) => {
                combined.extend_from_slice(&b7);
                parse_siconfi_rreo_07_summary(&b7, year, periodo, current_year)
                    .ok()
                    .flatten()
                    .map(|s| (s, url_07))
            }
            _ => None,
        };

        let Some(first_row) = rows.first() else {
            continue;
        };
        let ref_period = first_row.reference_period.clone();
        let is_prov = first_row.is_provisional;
        let cnt = rows.len();
        return OfficialFetchOutcome::Ingested {
            items: RreoYearBundle {
                rows,
                summary_01,
                summary_07,
                subfuncs,
                source_url: url_02.clone(),
                payload_sha256: sha256_hex(&combined),
                reference_period: ref_period.clone(),
                is_provisional: is_prov,
            },
            reference_year: Some(year),
            source_url: url_02,
            payload_sha256: sha256_hex(&combined),
            detail: format!(
                "SICONFI RREO Anexos 01/02 ({ref_period}, provisional={is_prov}): {cnt} funções LOA com dotação atualizada oficial."
            ),
        };
    }

    if let Some((url, hash)) = verified_empty {
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year: Some(year),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Omissão verificada: município sem RREO-Anexo 02 publicado no SICONFI para {year}."
            ),
        }
    } else {
        OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: format!("API SICONFI RREO ({year}) temporariamente indisponível."),
        }
    }
}

async fn fetch_siconfi_rgf_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
    current_year: i64,
    extrato_opt: Option<&(SiconfiExtratoSummary, String, String)>,
) -> OfficialFetchOutcome<SiconfiRgfMetrics> {
    let default_url = format!(
        "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade=Q&nr_periodo=3&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge_code}"
    );
    if is_distrito_federal_ibge(ibge_code) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(year),
            source_url: default_url,
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RGF"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): RGF municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
    }

    let mut optimized_attempts: Vec<(String, i64)> = Vec::new();
    let mut verified_empty: Option<(String, String)> = None;
    let fallback_attempts: &[(&str, i64)] = &[("Q", 3), ("Q", 2), ("Q", 1), ("S", 2), ("S", 1)];

    let attempts: Vec<(&str, i64)> = if let Some((ext, ext_url, ext_hash)) = extrato_opt {
        match ext.latest_rgf_period {
            Some((ref per, num)) => {
                optimized_attempts.push((per.clone(), num));
                for &(fp, fn_) in fallback_attempts {
                    if fp != per || fn_ != num {
                        optimized_attempts.push((String::from(fp), fn_));
                    }
                }
                optimized_attempts
                    .iter()
                    .map(|(p, n)| (p.as_str(), *n))
                    .collect()
            }
            None => {
                return OfficialFetchOutcome::EntityOmissionVerified {
                    reference_year: Some(year),
                    source_url: ext_url.clone(),
                    payload_sha256: ext_hash.clone(),
                    detail: format!(
                        "Omissão verificada via SICONFI extrato_entregas: Executivo sem RGF entregue em {year}."
                    ),
                };
            }
        }
    } else {
        fallback_attempts.to_vec()
    };

    for (per, num) in attempts {
        let url = format!(
            "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade={per}&nr_periodo={num}&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge_code}"
        );
        let Ok((status, bytes)) = get_bytes_with_retry(client, &url, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        let hash = sha256_hex(&bytes);
        let Ok(parsed) = parse_siconfi_rgf_metrics(&bytes, year, num, per, current_year) else {
            continue;
        };
        if let Some(mut metrics) = parsed {
            // Query RGF-Anexo 05 (Cash Availability vs. RP) for the same period; omission/failure does not fail RGF-01.
            let url_05 = format!(
                "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade={per}&nr_periodo={num}&co_tipo_demonstrativo=RGF&no_anexo=RGF-Anexo%2005&co_poder=E&id_ente={ibge_code}"
            );
            let mut combined = bytes;
            if let Ok((st5, b5)) = get_bytes_with_retry(client, &url_05, &[], 1).await
                && (200..300).contains(&st5)
                && let Ok(Some(m05)) = parse_siconfi_rgf_05_metrics(&b5, year, num, per, current_year)
            {
                combined.extend_from_slice(&b5);
                metrics.rgf_05 = Some((m05, url_05));
            }
            let combined_hash = sha256_hex(&combined);
            let ref_p = metrics.reference_period.clone();
            return OfficialFetchOutcome::Ingested {
                items: metrics,
                reference_year: Some(year),
                source_url: url,
                payload_sha256: combined_hash,
                detail: format!("SICONFI RGF Poder Executivo ({ref_p}) ingerido."),
            };
        }
        verified_empty = Some((url, hash));
    }

    if let Some((url, hash)) = verified_empty {
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year: Some(year),
            source_url: url,
            payload_sha256: hash,
            detail: format!("Omissão verificada: município sem RGF publicado no SICONFI para {year}."),
        }
    } else {
        OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: format!("API SICONFI RGF ({year}) temporariamente indisponível."),
        }
    }
}

async fn fetch_municipality_rreo_rgf_bundle(
    tid: String,
    ibge: String,
    target_years: Vec<i64>,
    current_year: i64,
    client: Option<reqwest::Client>,
) -> MunicipalityRreoRgfFetchResult {
    if is_distrito_federal_ibge(&ibge) {
        let df_rreo = OfficialFetchOutcome::Inapplicable {
            reference_year: None,
            source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge}"),
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RREO"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): ente federativo sem esfera municipal; RREO municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
        let df_rgf = OfficialFetchOutcome::Inapplicable {
            reference_year: None,
            source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge}"),
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RGF"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): RGF municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
        return MunicipalityRreoRgfFetchResult {
            tid,
            rreo_out: df_rreo,
            rgf_out: df_rgf,
            historical_rreo_payload: None,
            historical_rgf: Vec::new(),
        };
    }

    let Some(ref c) = client else {
        let off_rreo = OfficialFetchOutcome::SourceUnavailable {
            source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge}"),
            detail: String::from("Modo offline ou cliente HTTP indisponível."),
        };
        let off_rgf = OfficialFetchOutcome::SourceUnavailable {
            source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge}"),
            detail: String::from("Modo offline ou cliente HTTP indisponível."),
        };
        return MunicipalityRreoRgfFetchResult {
            tid,
            rreo_out: off_rreo,
            rgf_out: off_rgf,
            historical_rreo_payload: None,
            historical_rgf: Vec::new(),
        };
    };

    let mut rreo_bundles = Vec::new();
    let mut rreo_empty: Option<(i64, String, String)> = None;
    let mut rgf_list: Vec<(SiconfiRgfMetrics, String)> = Vec::new();
    let mut rgf_empty: Option<(i64, String, String)> = None;
    let mut dca_ab_list: Vec<(SiconfiDcaAbMetrics, String)> = Vec::new();
    let mut dca_ie_list: Vec<(Vec<SiconfiLoaRow>, String)> = Vec::new();
    let mut extrato_list: Vec<ExtratoYearTuple> = Vec::new();
    let mut latest_pub_at: Option<String> = None;

    for yr in target_years {
        let extrato = fetch_siconfi_extrato_entregas(c, &ibge, yr).await;
        if let Some((ref ext, ref ext_url, _)) = extrato {
            if ext.executive_deliveries_count > 0 {
                extrato_list.push((yr, ext.clone(), ext_url.clone()));
            }
            if let Some(ref pub_dt) = ext.latest_published_at
                && latest_pub_at.as_deref().is_none_or(|cur| pub_dt.as_str() > cur)
            {
                latest_pub_at = Some(pub_dt.clone());
            }
            if ext.has_dca {
                if let Some(ab) = fetch_siconfi_dca_ab_year_with_client(c, &ibge, yr).await {
                    dca_ab_list.push(ab);
                }
                if let Some(ie) = fetch_siconfi_dca_ie_year_with_client(c, &ibge, yr).await {
                    dca_ie_list.push(ie);
                }
            }
        }
        match fetch_siconfi_rreo_year_with_client(c, &ibge, yr, current_year, extrato.as_ref()).await
        {
            OfficialFetchOutcome::Ingested { items, .. } => rreo_bundles.push(items),
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year,
                source_url,
                payload_sha256,
                ..
            } => {
                let empty_yr = reference_year.unwrap_or(yr);
                if rreo_empty.as_ref().is_none_or(|(y, _, _)| empty_yr >= *y) {
                    rreo_empty = Some((empty_yr, source_url, payload_sha256));
                }
            }
            _ => {}
        }
        match fetch_siconfi_rgf_year_with_client(c, &ibge, yr, current_year, extrato.as_ref()).await
        {
            OfficialFetchOutcome::Ingested {
                items, source_url, ..
            } => rgf_list.push((items, source_url)),
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year,
                source_url,
                payload_sha256,
                ..
            } => {
                let empty_yr = reference_year.unwrap_or(yr);
                if rgf_empty.as_ref().is_none_or(|(y, _, _)| empty_yr >= *y) {
                    rgf_empty = Some((empty_yr, source_url, payload_sha256));
                }
            }
            _ => {}
        }
    }

    let pub_suffix = latest_pub_at
        .as_deref()
        .map(|dt| format!("; source_published_at={dt}"))
        .unwrap_or_default();

    let (rreo_out, historical_rreo_payload) = fold_rreo_year_outcomes(
        &ibge,
        &pub_suffix,
        rreo_bundles,
        dca_ab_list,
        dca_ie_list,
        extrato_list,
        rreo_empty,
    );

    let (rgf_out, historical_rgf) =
        fold_rgf_year_outcomes(&ibge, &pub_suffix, rgf_list, rgf_empty);

    MunicipalityRreoRgfFetchResult {
        tid,
        rreo_out,
        rgf_out,
        historical_rreo_payload,
        historical_rgf,
    }
}

fn fold_rreo_year_outcomes(
    ibge: &str,
    pub_suffix: &str,
    rreo_bundles: Vec<RreoYearBundle>,
    dca_ab_list: Vec<(SiconfiDcaAbMetrics, String)>,
    dca_ie_list: Vec<(Vec<SiconfiLoaRow>, String)>,
    extrato_list: Vec<ExtratoYearTuple>,
    rreo_empty: Option<(i64, String, String)>,
) -> (
    OfficialFetchOutcome<RreoWithDcaPayload>,
    Option<RreoWithDcaPayload>,
) {
    let latest_ingested = rreo_bundles
        .iter()
        .max_by_key(|b| b.rows.first().map_or(0, |r| r.fiscal_year));
    let latest_ingested_yr = latest_ingested.and_then(|b| b.rows.first().map(|r| r.fiscal_year));

    // Preserva inadimplência/omissão recente (empty_yr > latest_ingested_yr) sem apagar
    // o registro de omissão com safras históricas mais antigas.
    if let Some((empty_yr, url, hash)) = rreo_empty.as_ref()
        && latest_ingested_yr.is_none_or(|ing_yr| *empty_yr > ing_yr)
    {
        let hist = (!rreo_bundles.is_empty()
            || !dca_ab_list.is_empty()
            || !dca_ie_list.is_empty()
            || !extrato_list.is_empty())
            .then_some((rreo_bundles, dca_ab_list, dca_ie_list, extrato_list));
        return (
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year: Some(*empty_yr),
                source_url: url.clone(),
                payload_sha256: hash.clone(),
                detail: format!(
                    "Omissão verificada recente: município sem RREO publicado no SICONFI em {empty_yr} (última entrega anterior: {:?}){pub_suffix}.",
                    latest_ingested_yr
                ),
            },
            hist,
        );
    }

    if let Some(latest) = latest_ingested {
        let latest_yr = latest.rows.first().map_or(0, |r| r.fiscal_year);
        let total_rows: usize = rreo_bundles.iter().map(|b| b.rows.len()).sum();
        let src_url = latest.source_url.clone();
        let sha = latest.payload_sha256.clone();
        let ref_period = latest.reference_period.clone();
        let len_bundles = rreo_bundles.len();
        (
            OfficialFetchOutcome::Ingested {
                reference_year: Some(latest_yr),
                source_url: src_url,
                payload_sha256: sha,
                detail: format!(
                    "SICONFI RREO Anexos 01/02 ({len_bundles} anos, última safra {ref_period}): {total_rows} funções LOA reais (budget_basis=loa_authorized){pub_suffix}."
                ),
                items: (rreo_bundles, dca_ab_list, dca_ie_list, extrato_list),
            },
            None,
        )
    } else if let Some((yr, url, hash)) = rreo_empty {
        (
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year: Some(yr),
                source_url: url,
                payload_sha256: hash,
                detail: format!("Omissão verificada: município sem RREO publicado no SICONFI ({yr})."),
            },
            None,
        )
    } else {
        (
            OfficialFetchOutcome::SourceUnavailable {
                source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge}"),
                detail: String::from("API SICONFI RREO temporariamente indisponível."),
            },
            None,
        )
    }
}

fn fold_rgf_year_outcomes(
    ibge: &str,
    pub_suffix: &str,
    rgf_list: Vec<(SiconfiRgfMetrics, String)>,
    rgf_empty: Option<(i64, String, String)>,
) -> (
    OfficialFetchOutcome<Vec<SiconfiRgfMetrics>>,
    Vec<(SiconfiRgfMetrics, String)>,
) {
    let latest_ingested = rgf_list.iter().max_by_key(|(m, _)| m.fiscal_year);
    let latest_ingested_yr = latest_ingested.map(|(m, _)| m.fiscal_year);

    if let Some((empty_yr, url, hash)) = rgf_empty.as_ref()
        && latest_ingested_yr.is_none_or(|ing_yr| *empty_yr > ing_yr)
    {
        return (
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year: Some(*empty_yr),
                source_url: url.clone(),
                payload_sha256: hash.clone(),
                detail: format!(
                    "Omissão verificada recente: município sem RGF publicado no SICONFI em {empty_yr} (última entrega anterior: {:?}){pub_suffix}.",
                    latest_ingested_yr
                ),
            },
            rgf_list,
        );
    }

    if let Some((latest, _)) = latest_ingested {
        let latest_yr = latest.fiscal_year;
        let cnt = rgf_list.len();
        let ref_period = latest.reference_period.clone();
        let items: Vec<SiconfiRgfMetrics> = rgf_list.into_iter().map(|(m, _)| m).collect();
        (
            OfficialFetchOutcome::Ingested {
                reference_year: Some(latest_yr),
                source_url: format!(
                    "{SICONFI_RGF_BASE}?an_exercicio={latest_yr}&in_periodicidade=Q&nr_periodo=3&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge}"
                ),
                payload_sha256: sha256_hex(ref_period.as_bytes()),
                detail: format!(
                    "SICONFI RGF Poder Executivo ({cnt} anos, última safra {ref_period}){pub_suffix}."
                ),
                items,
            },
            Vec::new(),
        )
    } else if let Some((yr, url, hash)) = rgf_empty {
        (
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year: Some(yr),
                source_url: url,
                payload_sha256: hash,
                detail: format!("Omissão verificada: município sem RGF publicado no SICONFI ({yr})."),
            },
            Vec::new(),
        )
    } else {
        (
            OfficialFetchOutcome::SourceUnavailable {
                source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge}"),
                detail: String::from("API SICONFI RGF temporariamente indisponível."),
            },
            Vec::new(),
        )
    }
}

fn merge_dca_ie_rows_by_domain(rows: &[SiconfiLoaRow]) -> Vec<SiconfiLoaRow> {
    let mut merged: Vec<SiconfiLoaRow> = Vec::new();
    let mut idx_map: HashMap<(&'static str, i64), usize> = HashMap::new();
    for r in rows {
        if let Some(&idx) = idx_map.get(&(r.policy_domain_code, r.fiscal_year)) {
            let ex = &mut merged[idx];
            ex.authorized_cents = ex.authorized_cents.saturating_add(r.authorized_cents.max(0));
            ex.committed_cents = ex.committed_cents.saturating_add(r.committed_cents.max(0));
            ex.liquidated_cents = ex.liquidated_cents.saturating_add(r.liquidated_cents.max(0));
            ex.paid_cents = ex.paid_cents.saturating_add(r.paid_cents.max(0));
        } else {
            idx_map.insert((r.policy_domain_code, r.fiscal_year), merged.len());
            merged.push(r.clone());
        }
    }
    merged
}

fn existing_newer_omission_preserves_status(
    tx: &impl SqlExec,
    tid: &str,
    source_code: &str,
    new_ingested_year: Option<i64>,
) -> StoreResult<bool> {
    let Some(new_yr) = new_ingested_year else {
        return Ok(false);
    };
    let row = tx.query_opt(
        "SELECT status, reference_year FROM territory_data_provenance
         WHERE territory_id = ?1 AND source_code = ?2",
        &[SqlParam::from(tid), SqlParam::from(source_code)],
    )?;
    if let Some(r) = row {
        let st = r.get_string(0)?;
        let yr_opt = r.get_opt_i64(1)?;
        if st == "entity_omission_verified" && yr_opt.is_some_and(|existing_yr| existing_yr > new_yr) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Batch-synchronizes SICONFI RREO (`RREO-Anexo 01` and `02`, `2019..=2025`, `budget_basis='loa_authorized'`),
/// SICONFI RGF (`rgf_despesa_pessoal_rcl_pct`, `rgf_dcl_rcl_pct`), and Treasury CKAN Transfers
/// (`fundeb-por-municipio.csv`, `fpm-por-municipio.csv`, `transferenciamensalmunicipios...csv` via `tabmun.csv`),
/// optimizing queries via `/tt/extrato_entregas` (Executive branch) and supporting `--all-municipalities`.
pub async fn sync_siconfi_rreo_batch_with_options_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    years: &[i64],
    all_municipalities: bool,
) -> StoreResult<SiconfiRreoBatchReport> {
    db.init_schema()?;
    let target_years: Vec<i64> = if years.is_empty() {
        DEFAULT_RREO_YEARS.to_vec()
    } else {
        years.to_vec()
    };
    let current_year = current_utc_year();

    let selected = select_siconfi_municipality_targets(db, uf_filter, limit, all_municipalities)?;

    let mut report = SiconfiRreoBatchReport {
        years_requested: target_years.clone(),
        municipalities_checked: selected.len(),
        rreo_municipalities_ingested: 0,
        rreo_municipalities_inapplicable: 0,
        rreo_municipalities_omission_verified: 0,
        rreo_municipalities_unavailable: 0,
        loa_rows_upserted: 0,
        rreo_01_indicators_upserted: 0,
        rgf_municipalities_ingested: 0,
        rgf_indicators_upserted: 0,
        transfers: TesouroTransfersReport {
            status: String::from("pending"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::new(),
        },
    };

    let client = if online { build_http_client(25).ok() } else { None };

    for chunk in selected.chunks(4) {
        let futs = chunk.iter().map(|(tid, ibge)| {
            fetch_municipality_rreo_rgf_bundle(
                tid.clone(),
                ibge.clone(),
                target_years.clone(),
                current_year,
                client.clone(),
            )
        });
        let batch_outcomes =
            crate::common::run_bounded_join_set(futs, 4, "SICONFI RREO/RGF").await?;

        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for res in &batch_outcomes {
                let tid = &res.tid;
                let rreo_out = &res.rreo_out;
                let rgf_out = &res.rgf_out;
                let persist_rreo_payload = |report: &mut SiconfiRreoBatchReport,
                                            payload: &RreoWithDcaPayload|
                 -> StoreResult<()> {
                    let (items, dca_ab_items, dca_ie_items, extrato_items) = payload;
                    for b in items {
                        report.loa_rows_upserted +=
                            persist_siconfi_rreo_rows_db(tx, tid, &b.rows, &b.source_url, &now)?;
                        if let Some(ref s1) = b.summary_01 {
                            report.rreo_01_indicators_upserted +=
                                persist_siconfi_rreo_01_indicators_db(
                                    tx,
                                    tid,
                                    s1,
                                    &b.source_url,
                                    &now,
                                )?;
                        }
                        if let Some((ref s7, ref url_07)) = b.summary_07 {
                            report.rreo_01_indicators_upserted +=
                                persist_siconfi_rreo_07_indicators_db(
                                    tx,
                                    tid,
                                    s7,
                                    url_07,
                                    &now,
                                )?;
                        }
                        if let Some(ref sf) = b.subfuncs {
                            report.rreo_01_indicators_upserted +=
                                persist_siconfi_rreo_subfunc_indicators_db(
                                    tx,
                                    tid,
                                    sf,
                                    &b.source_url,
                                    &now,
                                )?;
                        }
                    }
                    for (ie_rows, ie_url) in dca_ie_items {
                        let merged_ie = merge_dca_ie_rows_by_domain(ie_rows);
                        let _ = persist_siconfi_loa_rows_db(tx, tid, &merged_ie, ie_url, &now)?;
                    }
                    for (ab, ab_url) in dca_ab_items {
                        report.rreo_01_indicators_upserted +=
                            persist_siconfi_dca_ab_indicators_db(tx, tid, ab, ab_url, &now)?;
                    }
                    for (ext_yr, ext_sum, ext_url) in extrato_items {
                        report.rreo_01_indicators_upserted +=
                            persist_siconfi_extrato_indicators_db(
                                tx, tid, *ext_yr, ext_sum, ext_url, &now,
                            )?;
                    }
                    Ok(())
                };

                let (rreo_ref_p, rreo_prov, rreo_ing_yr) = match rreo_out {
                    OfficialFetchOutcome::Ingested {
                        items: payload,
                        reference_year,
                        ..
                    } => {
                        persist_rreo_payload(&mut report, payload)?;
                        report.rreo_municipalities_ingested += 1;
                        let latest = payload
                            .0
                            .iter()
                            .max_by_key(|b| b.rows.first().map_or(0, |r| r.fiscal_year));
                        (
                            latest.map(|l| l.reference_period.as_str()),
                            latest.is_some_and(|l| l.is_provisional),
                            *reference_year,
                        )
                    }
                    OfficialFetchOutcome::Inapplicable { .. } => {
                        report.rreo_municipalities_inapplicable += 1;
                        (None, false, None)
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { reference_year, .. } => {
                        if let Some(ref hist_payload) = res.historical_rreo_payload {
                            persist_rreo_payload(&mut report, hist_payload)?;
                        }
                        report.rreo_municipalities_omission_verified += 1;
                        (None, false, *reference_year)
                    }
                    OfficialFetchOutcome::MeasuredZero { .. } => (None, false, None),
                    OfficialFetchOutcome::SourceUnavailable { .. } => {
                        report.rreo_municipalities_unavailable += 1;
                        (None, false, None)
                    }
                };
                let preserve_rreo_omission = matches!(rreo_out, OfficialFetchOutcome::Ingested { .. })
                    && existing_newer_omission_preserves_status(tx, tid, "siconfi_rreo", rreo_ing_yr)?;
                if !preserve_rreo_omission {
                    let rreo_meta = ProvenanceMeta {
                        source_total_records: None,
                        is_truncated: false,
                        reference_period: rreo_ref_p,
                        is_provisional: rreo_prov,
                        budget_basis: Some("loa_authorized"),
                    };
                    record_outcome_provenance_with_meta_db(
                        tx,
                        tid,
                        "A",
                        "siconfi_rreo",
                        "Tesouro Nacional — SICONFI (RREO Anexos 01/02)",
                        rreo_out,
                        |(bundles, _, _, _)| bundles.iter().map(|b| b.rows.len() as i64).sum(),
                        &now,
                        &rreo_meta,
                    )?;
                }

                let (rgf_ref_p, rgf_prov, rgf_ing_yr) = match rgf_out {
                    OfficialFetchOutcome::Ingested {
                        items,
                        source_url,
                        reference_year,
                        ..
                    } => {
                        for m in items {
                            report.rgf_indicators_upserted +=
                                persist_siconfi_rgf_indicators_db(tx, tid, m, source_url, &now)?;
                            if let Some((ref m05, ref url_05)) = m.rgf_05 {
                                report.rgf_indicators_upserted +=
                                    persist_siconfi_rgf_05_indicators_db(
                                        tx,
                                        tid,
                                        m05,
                                        url_05,
                                        &now,
                                    )?;
                            }
                        }
                        report.rgf_municipalities_ingested += 1;
                        let latest = items.iter().max_by_key(|m| m.fiscal_year);
                        (
                            latest.map(|l| l.reference_period.as_str()),
                            latest.is_some_and(|l| l.is_provisional),
                            *reference_year,
                        )
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { reference_year, .. } => {
                        for (m, src_url) in &res.historical_rgf {
                            report.rgf_indicators_upserted +=
                                persist_siconfi_rgf_indicators_db(tx, tid, m, src_url, &now)?;
                            if let Some((ref m05, ref url_05)) = m.rgf_05 {
                                report.rgf_indicators_upserted +=
                                    persist_siconfi_rgf_05_indicators_db(
                                        tx,
                                        tid,
                                        m05,
                                        url_05,
                                        &now,
                                    )?;
                            }
                        }
                        (None, false, *reference_year)
                    }
                    _ => (None, false, None),
                };
                let preserve_rgf_omission = matches!(rgf_out, OfficialFetchOutcome::Ingested { .. })
                    && existing_newer_omission_preserves_status(tx, tid, "siconfi_rgf", rgf_ing_yr)?;
                if !preserve_rgf_omission {
                    let rgf_meta = ProvenanceMeta {
                        source_total_records: None,
                        is_truncated: false,
                        reference_period: rgf_ref_p,
                        is_provisional: rgf_prov,
                        budget_basis: None,
                    };
                    record_outcome_provenance_with_meta_db(
                        tx,
                        tid,
                        "A",
                        "siconfi_rgf",
                        "Tesouro Nacional — SICONFI (RGF Poder Executivo)",
                        rgf_out,
                        |v| v.len() as i64,
                        &now,
                        &rgf_meta,
                    )?;
                }
            }
            Ok(())
        })?;

        if online {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    }

    report.transfers =
        sync_tesouro_transferencias_db(db, raw_dir, online, uf_filter, &target_years).await?;

    Ok(report)
}

pub async fn sync_siconfi_rreo_batch_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    years: &[i64],
) -> StoreResult<SiconfiRreoBatchReport> {
    sync_siconfi_rreo_batch_with_options_db(db, raw_dir, online, uf_filter, limit, years, false)
        .await
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::connectors::siconfi::rreo_rgf_parse::SiconfiRreoLoaRow;

    #[test]
    fn preserves_recent_omission_over_older_ingested_years_and_older_syncs() {
        let bundle_2023 = RreoYearBundle {
            rows: vec![SiconfiRreoLoaRow {
                policy_domain_code: "educacao",
                loa_function_code: "12",
                fiscal_year: 2023,
                authorized_cents: 120_000,
                committed_cents: 100_000,
                liquidated_cents: 90_000,
                reference_period: String::from("2023-B6"),
                is_provisional: false,
            }],
            summary_01: None,
            summary_07: None,
            subfuncs: None,
            source_url: String::from("https://siconfi.test/2023"),
            payload_sha256: String::from("sha2023"),
            reference_period: String::from("2023-B6"),
            is_provisional: false,
        };

        // 2025 omisso (EntityOmissionVerified) + 2023 ingerido -> status principal preserva omissão 2025 e hist preserva dados 2023
        let (rreo_out, hist) = fold_rreo_year_outcomes(
            "2611606",
            "",
            vec![bundle_2023],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Some((2025, String::from("https://siconfi.test/2025"), String::from("sha2025"))),
        );
        assert!(matches!(
            rreo_out,
            OfficialFetchOutcome::EntityOmissionVerified {
                reference_year: Some(2025),
                ..
            }
        ));
        assert!(hist.is_some());

        // DB já com omissão verificada de 2025 não pode ser sobrescrito por sync parcial de 2023
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            capiba_store::territory_repo::upsert_data_provenance_db(
                tx,
                "br-pe-recife",
                "A",
                "siconfi_rreo",
                "Tesouro Nacional — SICONFI (RREO)",
                "entity_omission_verified",
                Some(2025),
                0,
                None,
                None,
                "Omisso 2025",
                "2026-01-01T00:00:00Z",
            )?;
            assert!(existing_newer_omission_preserves_status(tx, "br-pe-recife", "siconfi_rreo", Some(2023))?);
            assert!(!existing_newer_omission_preserves_status(tx, "br-pe-recife", "siconfi_rreo", Some(2025))?);
            Ok(())
        })
        .unwrap();
    }
}
