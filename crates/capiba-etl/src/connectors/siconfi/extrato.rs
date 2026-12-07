//! SICONFI `/tt/extrato_entregas` parser and fetcher for Executive-branch report deliveries,
//! rectifications, and statutory submission delays.

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use chrono::{Days, NaiveDate};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::get_bytes_with_retry;
use crate::common::normalize_iso_date;

use super::{SICONFI_EXTRATO_ENTREGAS_URL, is_executive_siconfi_institution};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiconfiExtratoSummary {
    pub has_dca: bool,
    pub latest_rreo_period: Option<i64>,
    pub latest_rgf_period: Option<(String, i64)>,
    pub latest_published_at: Option<String>,
    pub executive_deliveries_count: usize,
    pub retificacoes_count: usize,
    pub max_atraso_entrega_dias: Option<i64>,
}

fn end_of_month_date(year: i32, month: u32) -> Option<NaiveDate> {
    if month == 12 {
        NaiveDate::from_ymd_opt(year, 12, 31)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)?.checked_sub_days(Days::new(1))
    }
}

fn siconfi_legal_deadline(
    ent_key: &str,
    periodicidade: &str,
    periodo: i64,
    exercicio: i64,
) -> Option<NaiveDate> {
    let yr = i32::try_from(exercicio).ok()?;
    match ent_key {
        "dca" => NaiveDate::from_ymd_opt(yr.checked_add(1)?, 4, 30),
        "rreo" if (1..=6).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 2).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        "rgf" if periodicidade == "S" && (1..=2).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 6).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        "rgf" if periodicidade == "Q" && (1..=3).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 4).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        _ => None,
    }
}

#[derive(Default)]
struct ExtratoGroupAcc {
    count: usize,
    explicit_re: usize,
    first_date: Option<NaiveDate>,
    deadline: Option<NaiveDate>,
}

/// Parses `/tt/extrato_entregas?id_ente={ibge}&an_referencia={ano}`, filtering strictly for
/// Executive-branch deliveries (excluding City Council / RPPS).
pub(crate) fn parse_siconfi_extrato_entregas(
    raw_bytes: &[u8],
) -> Result<SiconfiExtratoSummary, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI extrato_entregas: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(SiconfiExtratoSummary::default());
    };

    let mut summary = SiconfiExtratoSummary::default();
    let mut best_rgf_rank: Option<(i64, bool)> = None;
    let mut groups: HashMap<(String, String, i64), ExtratoGroupAcc> = HashMap::new();

    for it in items {
        let inst = it
            .get("instituicao")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !is_executive_siconfi_institution(inst) {
            continue;
        }
        let status_norm = normalize_pt_ascii(
            it.get("status_relatorio")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if matches!(
            status_norm.as_str(),
            "ed" | "em edicao"
                | "ex"
                | "excluido"
                | "excluida"
                | "de"
                | "deshomologado"
                | "ca"
                | "cancelado"
        ) {
            continue;
        }
        let is_retificado = status_norm == "re" || status_norm.contains("retificad");

        let parsed_iso_dt = it
            .get("data_status")
            .and_then(Value::as_str)
            .and_then(normalize_iso_date);
        if let Some(ref iso_dt) = parsed_iso_dt
            && summary
                .latest_published_at
                .as_deref()
                .is_none_or(|cur| iso_dt.as_str() > cur)
        {
            summary.latest_published_at = Some(iso_dt.clone());
        }
        let ent = normalize_pt_ascii(it.get("entregavel").and_then(Value::as_str).unwrap_or(""));
        let per_str = it
            .get("periodicidade")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let periodo = it.get("periodo").and_then(Value::as_i64).unwrap_or(0);
        let exercicio = it.get("exercicio").and_then(Value::as_i64);

        summary.executive_deliveries_count += 1;

        let (ent_key, norm_per): (&str, String) =
            if ent.contains("dca") || ent.contains("balanco anual") {
                summary.has_dca = true;
                (
                    "dca",
                    if per_str.is_empty() {
                        String::from("A")
                    } else {
                        per_str
                    },
                )
            } else if (ent.contains("rreo") || ent.contains("resumido de execucao orcamentaria"))
                && (1..=6).contains(&periodo)
            {
                summary.latest_rreo_period = Some(
                    summary
                        .latest_rreo_period
                        .map_or(periodo, |cur| cur.max(periodo)),
                );
                (
                    "rreo",
                    if per_str.is_empty() {
                        String::from("B")
                    } else {
                        per_str
                    },
                )
            } else if (ent.contains("rgf") || ent.contains("gestao fiscal")) && periodo >= 1 {
                let norm_per = if per_str == "S" { "S" } else { "Q" };
                let end_month = if norm_per == "S" {
                    periodo * 6
                } else {
                    periodo * 4
                };
                let rank = (end_month, norm_per == "Q");
                if best_rgf_rank.is_none_or(|cur| rank > cur) {
                    best_rgf_rank = Some(rank);
                    summary.latest_rgf_period = Some((String::from(norm_per), periodo));
                }
                ("rgf", String::from(norm_per))
            } else {
                (ent.as_str(), per_str)
            };

        let grp = groups
            .entry((String::from(ent_key), norm_per.clone(), periodo))
            .or_default();
        grp.count += 1;
        if is_retificado {
            grp.explicit_re += 1;
        }
        if let Some(ref iso_dt) = parsed_iso_dt
            && let Ok(dt) = NaiveDate::parse_from_str(iso_dt, "%Y-%m-%d")
            && grp.first_date.is_none_or(|cur| dt < cur)
        {
            grp.first_date = Some(dt);
        }
        if grp.deadline.is_none()
            && let Some(yr) = exercicio
        {
            grp.deadline = siconfi_legal_deadline(ent_key, &norm_per, periodo, yr);
        }
    }

    summary.retificacoes_count = groups
        .values()
        .map(|g| g.count.saturating_sub(1).max(g.explicit_re))
        .sum();
    summary.max_atraso_entrega_dias = groups
        .values()
        .filter_map(|g| match (g.first_date, g.deadline) {
            (Some(dt), Some(dl)) => Some((dt - dl).num_days().max(0)),
            _ => None,
        })
        .max();

    Ok(summary)
}

pub(super) async fn fetch_siconfi_extrato_entregas(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
) -> Option<(SiconfiExtratoSummary, String, String)> {
    let url =
        format!("{SICONFI_EXTRATO_ENTREGAS_URL}?id_ente={ibge_code}&an_referencia={year}");
    let (status, bytes) = get_bytes_with_retry(client, &url, &[], 1).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let summary = parse_siconfi_extrato_entregas(&bytes).ok()?;
    Some((summary, url, sha256_hex(&bytes)))
}
