#![forbid(unsafe_code)]

//! Conector Oficial Deflator Macroeconômico IPCA (IBGE SIDRA Tabela 1737 com fallback BCB SGS 433).
//!
//! Persiste a série anual oficial (`1994..=ano_corrente`) em `territory_indicators` no território
//! nacional `br` (`ipca_indice_numero`, base dez/1993 = 100, e `ipca_variacao_anual_pct`), com
//! proveniência verificável em `territory_data_provenance` (`source_code = "ibge_ipca_1737"`,
//! `axis_code = "A"`) e conversão segura via [`checked_scale_metric_x10000`].

use std::collections::BTreeMap;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};

pub const IBGE_IPCA_1737_BASE_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/1737";
pub const BCB_SGS_433_URL: &str =
    "https://api.bcb.gov.br/dados/serie/bcdata.sgs.433/dados?formato=json&dataInicial=01/01/1994";
pub const IPCA_MIN_YEAR: i64 = 1994;
/// Primeiro mês de vigência do Real (julho/1994 — Plano Real). Deflação automática pré-julho/1994
/// sem conversão monetária explícita (Cruzeiro Real / URV -> BRL) é recusada.
pub const IPCA_REAL_START_YEAR: i64 = 1994;
pub const IPCA_REAL_START_MONTH: u32 = 7;

/// Recusa deflação automática pré-julho/1994 (Cruzeiro Real / URV sem conversão explícita para BRL).
pub fn ensure_post_real_ipca_period(year: i64, month: u32) -> Result<(), String> {
    if !(1..=12).contains(&month) {
        return Err(format!("Mês IPCA inválido: {month}."));
    }
    if year < IPCA_REAL_START_YEAR
        || (year == IPCA_REAL_START_YEAR && month < IPCA_REAL_START_MONTH)
    {
        return Err(format!(
            "Deflação automática pré-julho/1994 recusada ({year:04}-{month:02}): exige conversão monetária explícita (Cruzeiro Real/URV -> Real BRL)."
        ));
    }
    Ok(())
}

/// Seleciona a âncora anual fechada de IPCA: quando o ano mais recente ainda não fechou dezembro
/// (`max_month < 12` / `is_provisional`), ancora no encerramento de dezembro de exercício anterior.
pub fn select_closed_ipca_anchor(points: &[IpcaAnnualPoint]) -> Option<&IpcaAnnualPoint> {
    points
        .iter()
        .filter(|p| !p.is_provisional && p.max_month == 12 && p.indice_numero.is_some())
        .max_by_key(|p| p.year)
}

/// Deflaciona/atualiza valor em BRL de `(from_year, from_month)` para a âncora fechada de dezembro
/// mais recente, recusando automaticamente períodos pré-julho/1994 (não-Real).
pub fn deflate_brl_by_ipca(
    amount_brl: f64,
    from_year: i64,
    from_month: u32,
    from_index: f64,
    points: &[IpcaAnnualPoint],
) -> Result<f64, String> {
    ensure_post_real_ipca_period(from_year, from_month)?;
    if !amount_brl.is_finite() || !from_index.is_finite() || from_index <= 0.0 {
        return Err(String::from("Valor ou índice IPCA de origem inválido/não-finito."));
    }
    let anchor = select_closed_ipca_anchor(points).ok_or_else(|| {
        String::from("Nenhuma âncora IPCA fechada de dezembro disponível para deflação.")
    })?;
    let anchor_idx = anchor
        .indice_numero
        .filter(|v| v.is_finite() && *v > 0.0)
        .ok_or_else(|| String::from("Índice IPCA da âncora fechado inválido."))?;
    Ok(amount_brl * (anchor_idx / from_index))
}

pub fn ibge_ipca_1737_url_through(year: i64, month: u32) -> String {
    let m = month.clamp(1, 12);
    format!(
        "{IBGE_IPCA_1737_BASE_URL}/periodos/199401-{year:04}{m:02}/variaveis/2266|2265?localidades=N1[all]"
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct IpcaAnnualPoint {
    pub year: i64,
    pub max_month: u32,
    pub is_provisional: bool,
    pub indice_numero: Option<f64>,
    pub variacao_anual_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcaSyncReport {
    pub status: String,
    pub source_provider: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub years_persisted: usize,
    pub indicators_upserted: usize,
    pub min_year: Option<i64>,
    pub max_year: Option<i64>,
    pub detail: String,
}

fn parse_ipca_num(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || matches!(t, "-" | ".." | "..." | "X" | "x") {
                return None;
            }
            t.replace(',', ".")
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
        }
        _ => None,
    }
}

/// Faz parsing de payload JSON do IBGE Agregados v3 (Tabela 1737, variáveis `2266` e `2265`)
/// agregando um ponto anual por ano (`1994..=current_year`, preferindo dezembro em anos fechados).
pub fn parse_ibge_sidra_1737_ipca(
    raw_bytes: &[u8],
    current_year: i64,
) -> Result<Vec<IpcaAnnualPoint>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON IBGE 1737 inválido: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| String::from("Resposta IBGE 1737 deve ser array JSON."))?;

    let mut idx_by_ym: BTreeMap<(i64, u32), f64> = BTreeMap::new();
    let mut var12_by_ym: BTreeMap<(i64, u32), f64> = BTreeMap::new();

    for var_obj in arr {
        let var_id = match var_obj.get("id") {
            Some(Value::String(s)) => s.trim().to_owned(),
            Some(Value::Number(n)) => n.to_string(),
            _ => continue,
        };
        let Some(series_map) = var_obj
            .pointer("/resultados/0/series/0/serie")
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (ym_key, raw_v) in series_map {
            let ym = ym_key.trim();
            if ym.len() != 6 || !ym.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(yr) = ym[0..4].parse::<i64>() else {
                continue;
            };
            let Ok(mo) = ym[4..6].parse::<u32>() else {
                continue;
            };
            if !(IPCA_MIN_YEAR..=current_year).contains(&yr) || !(1..=12).contains(&mo) {
                continue;
            }
            let Some(num) = parse_ipca_num(raw_v) else {
                continue;
            };
            match var_id.as_str() {
                "2266" if num > 0.0 => {
                    idx_by_ym.insert((yr, mo), num);
                }
                "2265" => {
                    var12_by_ym.insert((yr, mo), num);
                }
                _ => {}
            }
        }
    }

    let mut months_by_year: BTreeMap<i64, u32> = BTreeMap::new();
    for &(yr, mo) in idx_by_ym.keys().chain(var12_by_ym.keys()) {
        let entry = months_by_year.entry(yr).or_insert(mo);
        if mo > *entry {
            *entry = mo;
        }
    }

    let mut out = Vec::with_capacity(months_by_year.len());
    for (yr, max_m) in months_by_year {
        let chosen_m = if idx_by_ym.contains_key(&(yr, 12)) || var12_by_ym.contains_key(&(yr, 12)) {
            12
        } else {
            max_m
        };
        let idx = idx_by_ym.get(&(yr, chosen_m)).copied();
        let var_pct = var12_by_ym.get(&(yr, chosen_m)).copied().or_else(|| {
            let cur = idx?;
            let prev = if yr == IPCA_MIN_YEAR && chosen_m == 12 {
                100.0
            } else if chosen_m < 12 {
                // Rollover / ano parcial sem dezembro fechado: ancora preferencialmente no dezembro
                // fechado do exercício anterior antes de recorrer ao mesmo mês do ano anterior.
                idx_by_ym
                    .get(&(yr - 1, 12))
                    .or_else(|| idx_by_ym.get(&(yr - 1, chosen_m)))
                    .copied()?
            } else {
                idx_by_ym.get(&(yr - 1, chosen_m)).copied()?
            };
            (prev > 0.0).then(|| ((cur / prev) - 1.0) * 100.0)
        });
        if idx.is_none() && var_pct.is_none() {
            continue;
        }
        let is_provisional = chosen_m < 12;
        let _ = current_year;
        out.push(IpcaAnnualPoint {
            year: yr,
            max_month: chosen_m,
            is_provisional,
            indice_numero: idx,
            variacao_anual_pct: var_pct,
        });
    }

    if out.is_empty() {
        return Err(String::from(
            "Nenhum ponto IPCA válido encontrado no payload IBGE SIDRA 1737.",
        ));
    }
    Ok(out)
}

/// Faz parsing de fallback JSON do BCB SGS Série 433 (`[{"data":"DD/MM/YYYY","valor":"..."}]`),
/// encadeando o número-índice (base dez/1993 = 100) e a variação anual/12m (%).
pub fn parse_bcb_sgs_433_ipca(
    raw_bytes: &[u8],
    current_year: i64,
) -> Result<Vec<IpcaAnnualPoint>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON BCB SGS 433 inválido: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| String::from("Resposta BCB SGS 433 deve ser array JSON."))?;

    let mut monthly: BTreeMap<(i64, u32), f64> = BTreeMap::new();
    for item in arr {
        let Some(date_str) = item.get("data").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let parts: Vec<&str> = date_str.split('/').collect();
        if parts.len() != 3 {
            continue;
        }
        let Ok(mo) = parts[1].parse::<u32>() else {
            continue;
        };
        let Ok(yr) = parts[2].parse::<i64>() else {
            continue;
        };
        if !(IPCA_MIN_YEAR..=current_year).contains(&yr) || !(1..=12).contains(&mo) {
            continue;
        }
        let Some(pct) = item.get("valor").and_then(parse_ipca_num) else {
            continue;
        };
        monthly.insert((yr, mo), pct);
    }

    if monthly.is_empty() {
        return Err(String::from(
            "Nenhum ponto mensal IPCA válido encontrado no payload BCB SGS 433.",
        ));
    }

    let mut chained_idx: BTreeMap<(i64, u32), f64> = BTreeMap::new();
    let mut cur_idx = 100.0_f64;
    let mut months_by_year: BTreeMap<i64, u32> = BTreeMap::new();

    for (&(yr, mo), &pct) in &monthly {
        cur_idx *= 1.0 + (pct / 100.0);
        if !cur_idx.is_finite() || cur_idx <= 0.0 {
            continue;
        }
        chained_idx.insert((yr, mo), cur_idx);
        let entry = months_by_year.entry(yr).or_insert(mo);
        if mo > *entry {
            *entry = mo;
        }
    }

    let mut out = Vec::with_capacity(months_by_year.len());
    for (yr, max_m) in months_by_year {
        let chosen_m = if chained_idx.contains_key(&(yr, 12)) {
            12
        } else {
            max_m
        };
        let Some(&idx) = chained_idx.get(&(yr, chosen_m)) else {
            continue;
        };
        let var_pct = if yr == IPCA_MIN_YEAR && chosen_m == 12 && chained_idx.contains_key(&(1994, 1)) {
            Some(((idx / 100.0) - 1.0) * 100.0)
        } else if chosen_m < 12 {
            // Rollover / ano parcial: ancora preferencialmente no encerramento de dezembro do
            // exercício anterior quando disponível.
            chained_idx
                .get(&(yr - 1, 12))
                .or_else(|| chained_idx.get(&(yr - 1, chosen_m)))
                .copied()
                .filter(|&prev| prev > 0.0)
                .map(|prev| ((idx / prev) - 1.0) * 100.0)
        } else {
            chained_idx
                .get(&(yr - 1, chosen_m))
                .copied()
                .filter(|&prev| prev > 0.0)
                .map(|prev| ((idx / prev) - 1.0) * 100.0)
        };
        let is_provisional = chosen_m < 12;
        let _ = current_year;
        out.push(IpcaAnnualPoint {
            year: yr,
            max_month: chosen_m,
            is_provisional,
            indice_numero: Some(idx),
            variacao_anual_pct: var_pct,
        });
    }

    Ok(out)
}

pub fn persist_ipca_points_db(
    db: &CivicSqlDb,
    points: &[IpcaAnnualPoint],
    source_provider: &str,
    source_url: &str,
    payload_sha256: &str,
    cache_path: Option<String>,
) -> StoreResult<IpcaSyncReport> {
    let br_exists = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some();
    if !br_exists {
        return Err(StoreError::BadRequest(String::from(
            "Território nacional 'br' ausente em territories; execute a fundação nacional antes de sincronizar IPCA.",
        )));
    }

    let now = utc_now_iso();
    let src_name = "IBGE / BCB — IPCA Oficial (Tabela SIDRA 1737 / SGS 433)";
    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES ('br', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            unit = EXCLUDED.unit,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    let mut indicators_upserted = 0_usize;
    let mut years_persisted = 0_usize;
    let mut min_yr: Option<i64> = None;
    let mut max_yr: Option<i64> = None;
    let mut max_period: Option<String> = None;
    let mut max_is_prov = false;

    db.in_transaction(|tx| {
        for pt in points {
            let period = if pt.is_provisional {
                format!("{}-01..{:02}", pt.year, pt.max_month)
            } else {
                pt.year.to_string()
            };
            let mut local_cnt = 0_usize;

            if let Some(idx_val) = pt.indice_numero
                && let Some(scaled) = checked_scale_metric_x10000(idx_val)
            {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from("ipca_indice_numero"),
                        SqlParam::Int(scaled),
                        SqlParam::from("indice_dez1993_100"),
                        SqlParam::Int(pt.year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(i64::from(pt.is_provisional)),
                        SqlParam::from(&period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
                local_cnt += 1;
            }
            if let Some(var_val) = pt.variacao_anual_pct
                && let Some(scaled) = checked_scale_metric_x10000(var_val)
            {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from("ipca_variacao_anual_pct"),
                        SqlParam::Int(scaled),
                        SqlParam::from("pct"),
                        SqlParam::Int(pt.year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(i64::from(pt.is_provisional)),
                        SqlParam::from(&period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
                local_cnt += 1;
            }

            if local_cnt > 0 {
                years_persisted += 1;
                min_yr = Some(min_yr.map_or(pt.year, |m| m.min(pt.year)));
                if max_yr.is_none_or(|m| pt.year >= m) {
                    max_yr = Some(pt.year);
                    max_period = Some(period);
                    max_is_prov = pt.is_provisional;
                }
            }
        }

        let meta = ProvenanceMeta {
            source_total_records: Some(years_persisted as i64),
            is_truncated: false,
            reference_period: max_period.as_deref(),
            is_provisional: max_is_prov,
            budget_basis: None,
        };
        let detail = format!(
            "Série oficial IPCA ({source_provider}): {indicators_upserted} indicadores em {years_persisted} ano(s) ({}..={}).",
            min_yr.unwrap_or(IPCA_MIN_YEAR),
            max_yr.unwrap_or(IPCA_MIN_YEAR)
        );
        upsert_data_provenance_with_meta_db(
            tx,
            "br",
            "A",
            "ibge_ipca_1737",
            "IBGE — IPCA (Deflator Oficial Tabela 1737 / BCB SGS 433)",
            if indicators_upserted > 0 {
                "ingested"
            } else {
                "source_unavailable"
            },
            max_yr,
            indicators_upserted as i64,
            Some(source_url),
            Some(payload_sha256),
            &detail,
            &now,
            &meta,
        )?;
        Ok(())
    })?;

    Ok(IpcaSyncReport {
        status: if indicators_upserted > 0 {
            String::from("ingested")
        } else {
            String::from("source_unavailable")
        },
        source_provider: source_provider.to_owned(),
        source_url: source_url.to_owned(),
        cache_path,
        payload_sha256: Some(payload_sha256.to_owned()),
        years_persisted,
        indicators_upserted,
        min_year: min_yr,
        max_year: max_yr,
        detail: format!(
            "IPCA ({source_provider}) persistido em 'br': {indicators_upserted} indicadores ({years_persisted} anos)."
        ),
    })
}

/// Sincroniza a série oficial IPCA (IBGE SIDRA 1737 com fallback BCB SGS 433 e cache local em `data/raw/ipca/`).
pub async fn sync_ipca_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
) -> StoreResult<IpcaSyncReport> {
    db.init_schema()?;
    let now_dt = Utc::now().date_naive();
    let current_year = i64::from(now_dt.year());
    let current_month = now_dt.month();
    let sidra_url = ibge_ipca_1737_url_through(current_year, current_month);

    let cache_dir = source_cache_dir(raw_dir, "ipca");
    let sidra_cache = cache_dir.join("sidra_1737_ipca.json");
    let bcb_cache = cache_dir.join("bcb_sgs_433_ipca.json");

    // 1. Tenta cache local SIDRA 1737
    if sidra_cache.is_file()
        && let Ok(bytes) = std::fs::read(&sidra_cache)
        && let Ok(pts) = parse_ibge_sidra_1737_ipca(&bytes, current_year)
    {
        let sha = sha256_file(&sidra_cache).unwrap_or_else(|_| sha256_hex(&bytes));
        return persist_ipca_points_db(
            db,
            &pts,
            "ibge_sidra_1737",
            &sidra_url,
            &sha,
            Some(sidra_cache.display().to_string()),
        );
    }

    // 2. Tenta cache local BCB SGS 433
    if bcb_cache.is_file()
        && let Ok(bytes) = std::fs::read(&bcb_cache)
        && let Ok(pts) = parse_bcb_sgs_433_ipca(&bytes, current_year)
    {
        let sha = sha256_file(&bcb_cache).unwrap_or_else(|_| sha256_hex(&bytes));
        return persist_ipca_points_db(
            db,
            &pts,
            "bcb_sgs_433",
            BCB_SGS_433_URL,
            &sha,
            Some(bcb_cache.display().to_string()),
        );
    }

    if online {
        std::fs::create_dir_all(&cache_dir)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache IPCA: {e}")))?;
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP IPCA: {e}")))?;

        // 3. Consulta primária IBGE SIDRA 1737
        if let Ok((status, bytes)) = get_bytes_with_retry(&client, &sidra_url, &[], 2).await
            && (200..300).contains(&status)
            && let Ok(pts) = parse_ibge_sidra_1737_ipca(&bytes, current_year)
        {
            let tmp = sidra_cache.with_extension("json.part");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &sidra_cache);
            }
            let sha = sha256_hex(&bytes);
            return persist_ipca_points_db(
                db,
                &pts,
                "ibge_sidra_1737",
                &sidra_url,
                &sha,
                Some(sidra_cache.display().to_string()),
            );
        }

        // 4. Fallback BCB SGS 433
        if let Ok((status, bytes)) = get_bytes_with_retry(&client, BCB_SGS_433_URL, &[], 2).await
            && (200..300).contains(&status)
            && let Ok(pts) = parse_bcb_sgs_433_ipca(&bytes, current_year)
        {
            let tmp = bcb_cache.with_extension("json.part");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &bcb_cache);
            }
            let sha = sha256_hex(&bytes);
            return persist_ipca_points_db(
                db,
                &pts,
                "bcb_sgs_433",
                BCB_SGS_433_URL,
                &sha,
                Some(bcb_cache.display().to_string()),
            );
        }
    }

    let now = utc_now_iso();
    if db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some()
    {
        upsert_data_provenance_with_meta_db(
            db,
            "br",
            "A",
            "ibge_ipca_1737",
            "IBGE — IPCA (Deflator Oficial Tabela 1737 / BCB SGS 433)",
            "source_unavailable",
            None,
            0,
            Some(&sidra_url),
            None,
            "Cache IPCA ausente e APIs IBGE SIDRA 1737 / BCB SGS 433 indisponíveis ou modo offline.",
            &now,
            &ProvenanceMeta::default(),
        )?;
    }

    Ok(IpcaSyncReport {
        status: String::from("source_unavailable"),
        source_provider: String::from("none"),
        source_url: sidra_url,
        cache_path: None,
        payload_sha256: None,
        years_persisted: 0,
        indicators_upserted: 0,
        min_year: None,
        max_year: None,
        detail: String::from(
            "IPCA indisponível: sem cache local em data/raw/ipca/ e sem resposta online.",
        ),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn parses_ibge_sidra_1737_and_bcb_sgs_433_and_persists_with_provenance() {
        let sidra_json = br#"[
            {
                "id": "2266",
                "resultados": [{
                    "series": [{
                        "localidade": {"id": "1"},
                        "serie": {
                            "199312": "100.0000",
                            "199412": "1016.4300",
                            "202412": "7100.1234",
                            "202606": "7450.5678"
                        }
                    }]
                }]
            },
            {
                "id": "2265",
                "resultados": [{
                    "series": [{
                        "localidade": {"id": "1"},
                        "serie": {
                            "199412": "916.43",
                            "202412": "4.83",
                            "202606": "4.92"
                        }
                    }]
                }]
            }
        ]"#;
        let pts = parse_ibge_sidra_1737_ipca(sidra_json, 2026).expect("parse sidra");
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0].year, 1994);
        assert!(!pts[0].is_provisional);
        assert!((pts[0].indice_numero.unwrap() - 1016.43).abs() < 1e-6);
        assert!((pts[0].variacao_anual_pct.unwrap() - 916.43).abs() < 1e-6);
        assert_eq!(pts[2].year, 2026);
        assert!(pts[2].is_provisional);
        assert_eq!(pts[2].max_month, 6);

        // BCB SGS 433 fallback chaining test
        let mut bcb_items = Vec::new();
        // 1994: 12 months at ~20% each -> chained index > 100
        for m in 1..=12 {
            bcb_items.push(format!(r#"{{"data":"01/{m:02}/1994","valor":"2.00"}}"#));
        }
        for m in 1..=12 {
            bcb_items.push(format!(r#"{{"data":"01/{m:02}/1995","valor":"1.00"}}"#));
        }
        let bcb_json = format!("[{}]", bcb_items.join(","));
        let bcb_pts = parse_bcb_sgs_433_ipca(bcb_json.as_bytes(), 2026).expect("parse bcb");
        assert_eq!(bcb_pts.len(), 2);
        assert_eq!(bcb_pts[0].year, 1994);
        let expected_94_idx = 100.0 * 1.02_f64.powi(12);
        assert!((bcb_pts[0].indice_numero.unwrap() - expected_94_idx).abs() < 1e-6);
        assert!((bcb_pts[0].variacao_anual_pct.unwrap() - (expected_94_idx - 100.0)).abs() < 1e-6);
        let expected_95_var = (1.01_f64.powi(12) - 1.0) * 100.0;
        assert!((bcb_pts[1].variacao_anual_pct.unwrap() - expected_95_var).abs() < 1e-6);

        // Persist to SQLite DB on 'br'
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed br");

        let rep = persist_ipca_points_db(
            &db,
            &pts,
            "ibge_sidra_1737",
            &ibge_ipca_1737_url_through(2026, 6),
            &sha256_hex(sidra_json),
            None,
        )
        .expect("persist");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.years_persisted, 3);
        assert_eq!(rep.indicators_upserted, 6);

        let idx_24 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'ipca_indice_numero' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(idx_24.get_i64(0).unwrap(), 71_001_234);
        assert_eq!(idx_24.get_i64(1).unwrap(), 0);

        let var_26 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'ipca_variacao_anual_pct' AND reference_year = 2026",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(var_26.get_i64(0).unwrap(), 49_200);
        assert_eq!(var_26.get_i64(1).unwrap(), 1);
        assert_eq!(var_26.get_string(2).unwrap(), "2026-01..06");

        let prov = db
            .query_opt(
                "SELECT axis_code, status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br' AND source_code = 'ibge_ipca_1737'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_string(0).unwrap(), "A");
        assert_eq!(prov.get_string(1).unwrap(), "ingested");
        assert_eq!(prov.get_i64(2).unwrap(), 6);
    }

    #[tokio::test]
    async fn sync_ipca_db_uses_cache_and_reports_unavailable_when_missing_offline() {
        let tmp = std::env::temp_dir().join(format!("capiba-ipca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        std::fs::create_dir_all(&raw_dir).expect("mkdir");

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed br");

        let unavail = sync_ipca_db(&db, &raw_dir, false).await.expect("offline unavail");
        assert_eq!(unavail.status, "source_unavailable");

        let ipca_cache_dir = raw_dir.join("ipca");
        std::fs::create_dir_all(&ipca_cache_dir).expect("mkdir ipca");
        std::fs::write(
            ipca_cache_dir.join("bcb_sgs_433_ipca.json"),
            r#"[{"data":"01/01/2024","valor":"0.42"},{"data":"01/12/2024","valor":"0.52"}]"#,
        )
        .expect("write bcb cache");

        let cached_rep = sync_ipca_db(&db, &raw_dir, false).await.expect("offline cache");
        assert_eq!(cached_rep.status, "ingested");
        assert_eq!(cached_rep.source_provider, "bcb_sgs_433");
        assert_eq!(cached_rep.years_persisted, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ipca_handles_january_rollover_december_anchor_and_blocks_pre_real_deflation() {
        let sidra_rollover = br#"[
            {
                "id": "2266",
                "resultados": [{
                    "series": [{
                        "localidade": {"id": "1"},
                        "serie": {
                            "202412": "7100.0000",
                            "202511": "7400.0000",
                            "202601": "7450.0000"
                        }
                    }]
                }]
            }
        ]"#;
        // Em janeiro de 2026, 2025 ainda não fechou dezembro (`max_m == 11 < 12`) e 2026 está em `m == 1`.
        let pts = parse_ibge_sidra_1737_ipca(sidra_rollover, 2026).expect("rollover");
        assert_eq!(pts.len(), 3);
        assert!(!pts[0].is_provisional && pts[0].year == 2024 && pts[0].max_month == 12);
        assert!(pts[1].is_provisional && pts[1].year == 2025 && pts[1].max_month == 11);
        assert!(pts[2].is_provisional && pts[2].year == 2026 && pts[2].max_month == 1);

        // Âncora fechada deve recuar para dezembro de 2024, nunca usar parcial de 2025/2026.
        let anchor = select_closed_ipca_anchor(&pts).expect("closed anchor");
        assert_eq!(anchor.year, 2024);
        assert_eq!(anchor.max_month, 12);

        // Deflação pré-julho/1994 (Cruzeiro Real / URV) deve ser explicitamente recusada.
        assert!(ensure_post_real_ipca_period(1994, 6).is_err());
        assert!(ensure_post_real_ipca_period(1993, 12).is_err());
        assert!(deflate_brl_by_ipca(1000.0, 1994, 6, 100.0, &pts).is_err());
        assert!(ensure_post_real_ipca_period(1994, 7).is_ok());
        let deflated = deflate_brl_by_ipca(1000.0, 1994, 7, 1000.0, &pts).expect("post-real");
        assert!((deflated - 7100.0).abs() < 1e-6);

        // BCB SGS 433 com rollover de janeiro: 2026-01 ancora em 2025-12 fechado.
        let bcb_rollover = br#"[
            {"data":"01/12/2025","valor":"0.50"},
            {"data":"01/01/2026","valor":"1.00"}
        ]"#;
        let bcb_pts = parse_bcb_sgs_433_ipca(bcb_rollover, 2026).expect("bcb rollover");
        assert_eq!(bcb_pts[0].year, 2025);
        assert!(!bcb_pts[0].is_provisional);
        assert_eq!(bcb_pts[1].year, 2026);
        assert!(bcb_pts[1].is_provisional);
        assert!((bcb_pts[1].variacao_anual_pct.unwrap() - 1.0).abs() < 1e-6);
    }
}
