#![forbid(unsafe_code)]

//! Conector Oficial STN / Tesouro Transparente — CAUC (Serviço Auxiliar de Informações
//! para Transferências Voluntárias, `handoff-etl-parte6.md §7 [P1]`, Eixo A).
//!
//! Baixa e cacheia o relatório aberto municipal do CAUC via CKAN do Tesouro Transparente
//! (`13+` subitens dos grupos `I..V`), preserva rigorosamente a semântica Codd de 4 estados:
//! - `regular` (data de validade `dd/mm/aa` ou `dd/mm/aaaa`)
//! - `irregular` (`"!"`)
//! - `suspenso_liminar` (`"*"` / decisão judicial ou liminar — exposto separadamente para nunca
//!   mascarar irregularidade subjacente como adimplência regular)
//! - `inapplicable` (`"-"`, vazio ou `"N/A"`)
//!
//! Todos os indicadores gravados em `territory_indicators` são estritamente selos laterais
//! diagnósticos Zero-PII (fora dos índices compostos `s_gov_ppm`, `s_epi_ppm`, `s_vital_ppm`).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{decode_latin1_or_utf8, digits_only, parse_delimited_line};
use crate::common::hash::sha256_file;
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};

pub const CAUC_CKAN_PACKAGE_SHOW_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/api/3/action/package_show?id=cauc";
pub const CAUC_MUNICIPIOS_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/72b5f371-0c35-4613-8076-c99c821a6410/resource/07af297a-5e59-494a-a88a-55ddfd2f4b01/download/relatorio-situacao-de-varios-entes---municipios---uf-todas---abrangencia-1.csv";
pub const CAUC_SOURCE_NAME: &str = "STN / Tesouro Transparente — CAUC";
pub const CAUC_SOURCE_CODE: &str = "stn_cauc";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = 0,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaucCellState {
    Regular,
    Irregular,
    SuspensoLiminar,
    Inapplicable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaucMunicipalityRow {
    pub ibge7: String,
    pub uf: String,
    pub regular_count: usize,
    pub irregular_count: usize,
    pub suspenso_liminar_count: usize,
    pub inapplicable_count: usize,
    pub evaluated_count: usize,
    pub siope_3_2_3: CaucCellState,
    pub siops_3_2_4: CaucCellState,
    pub crp_rpps_4_2: CaucCellState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaucParsedSnapshot {
    pub snapshot_date_iso: String,
    pub reference_year: i64,
    pub requirement_columns: usize,
    pub rows: Vec<CaucMunicipalityRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaucSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub snapshot_date: String,
    pub requirement_columns: usize,
    pub rows_parsed: usize,
    pub municipalities_matched: usize,
    pub indicators_upserted: usize,
    pub total_irregular_checks: usize,
    pub total_suspenso_liminar_checks: usize,
    pub detail: String,
}

fn is_cauc_validity_date(trimmed: &str) -> bool {
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 3 {
        return false;
    }
    let valid_d = (1..=2).contains(&parts[0].len()) && parts[0].bytes().all(|b| b.is_ascii_digit());
    let valid_m = (1..=2).contains(&parts[1].len()) && parts[1].bytes().all(|b| b.is_ascii_digit());
    let valid_y = matches!(parts[2].len(), 2 | 4) && parts[2].bytes().all(|b| b.is_ascii_digit());
    valid_d && valid_m && valid_y
}

/// Classifica uma célula de requisito CAUC nos 4 estados Codd sem confundir liminar com regularidade.
pub fn classify_cauc_cell(raw: &str) -> CaucCellState {
    let t = raw.trim();
    if t.is_empty() || t == "-" {
        return CaucCellState::Inapplicable;
    }
    if t == "!" {
        return CaucCellState::Irregular;
    }
    if t == "*" || t == "**" {
        return CaucCellState::SuspensoLiminar;
    }
    if is_cauc_validity_date(t) {
        return CaucCellState::Regular;
    }
    let norm = normalize_pt_ascii(t);
    if norm.is_empty() || norm == "na" || norm == "n/a" || norm.contains("nao se aplica") {
        CaucCellState::Inapplicable
    } else if norm.contains("liminar") || norm.contains("suspens") || norm.contains("judicial") {
        CaucCellState::SuspensoLiminar
    } else if norm.contains("irregular") || norm.contains("penden") || norm.contains("inadimpl") {
        CaucCellState::Irregular
    } else if norm == "regular" || norm.contains("adimpl") {
        CaucCellState::Regular
    } else {
        CaucCellState::Inapplicable
    }
}

fn extract_snapshot_date_iso(lines: &[&str], fallback_year: i64) -> (String, i64) {
    for line in lines.iter().take(8) {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("data da pesquisa:") {
            let tail = &line[pos + "data da pesquisa:".len()..];
            let cleaned: String = tail
                .trim()
                .trim_matches('"')
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '/')
                .collect();
            let parts: Vec<&str> = cleaned.split('/').collect();
            if parts.len() == 3
                && parts[0].len() == 2
                && parts[1].len() == 2
                && parts[2].len() == 4
                && let Ok(yr) = parts[2].parse::<i64>()
                && (2015..=2100).contains(&yr)
            {
                return (format!("{}-{}-{}", parts[2], parts[1], parts[0]), yr);
            }
        }
    }
    (format!("{fallback_year}-01-01"), fallback_year)
}

fn is_requirement_col_header(hdr: &str) -> bool {
    let t = hdr.trim().trim_matches('"');
    let Some(first) = t.chars().next() else {
        return false;
    };
    matches!(first, '1'..='5')
        && t.contains('.')
        && t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Faz parsing determinístico do CSV oficial municipal do CAUC (`;`, Latin-1/UTF-8),
/// ignorando linhas de preâmbulo (`Data da Pesquisa: ...`) e legendas de rodapé.
pub(crate) fn parse_cauc_municipios_csv(
    raw_bytes: &[u8],
    fallback_year: i64,
) -> Result<CaucParsedSnapshot, String> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.is_empty() {
        return Err(String::from("CSV CAUC vazio."));
    }

    let (snapshot_date_iso, reference_year) = extract_snapshot_date_iso(&lines, fallback_year);

    let mut hdr_idx: Option<usize> = None;
    let mut hdr_cols: Vec<String> = Vec::new();
    for (idx, line) in lines.iter().take(20).enumerate() {
        let cols = parse_delimited_line(line, ';');
        let norm_cols: Vec<String> = cols.iter().map(|c| normalize_pt_ascii(c)).collect();
        let has_uf = norm_cols.iter().any(|c| c == "uf");
        let has_ibge = norm_cols
            .iter()
            .any(|c| c == "codigo ibge" || c == "cod ibge" || c == "ibge");
        if has_uf && has_ibge {
            hdr_idx = Some(idx);
            hdr_cols = cols;
            break;
        }
    }

    let Some(start_idx) = hdr_idx else {
        return Err(String::from("Cabeçalho do CSV CAUC (UF / Código IBGE) não localizado."));
    };

    let mut i_uf: Option<usize> = None;
    let mut i_ibge: Option<usize> = None;
    let mut req_cols: Vec<(usize, String)> = Vec::new();
    for (idx, raw_hdr) in hdr_cols.iter().enumerate() {
        let trimmed = raw_hdr.trim().trim_matches('"');
        let norm = normalize_pt_ascii(trimmed);
        if norm == "uf" && i_uf.is_none() {
            i_uf = Some(idx);
        } else if (norm == "codigo ibge" || norm == "cod ibge" || norm == "ibge")
            && i_ibge.is_none()
        {
            i_ibge = Some(idx);
        } else if is_requirement_col_header(trimmed) {
            req_cols.push((idx, trimmed.to_owned()));
        }
    }

    let (Some(i_uf), Some(i_ibge)) = (i_uf, i_ibge) else {
        return Err(String::from("Colunas obrigatórias UF/Código IBGE ausentes no CAUC."));
    };
    if req_cols.is_empty() {
        return Err(String::from("Nenhuma coluna de requisito CAUC (1.1..5.x) encontrada."));
    }

    let col_323 = req_cols.iter().find(|(_, k)| k == "3.2.3").map(|(i, _)| *i);
    let col_324 = req_cols.iter().find(|(_, k)| k == "3.2.4").map(|(i, _)| *i);
    let col_42 = req_cols.iter().find(|(_, k)| k == "4.2").map(|(i, _)| *i);

    let mut rows = Vec::new();
    for line in lines.iter().skip(start_idx + 1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, ';');
        let uf_raw = cols.get(i_uf).map(|s| s.trim()).unwrap_or("");
        let ibge_raw = cols.get(i_ibge).map(|s| digits_only(s)).unwrap_or_default();
        if uf_raw.len() != 2 || !uf_raw.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        if ibge_raw.len() != 7 {
            continue;
        }

        let mut regular_count = 0_usize;
        let mut irregular_count = 0_usize;
        let mut suspenso_liminar_count = 0_usize;
        let mut inapplicable_count = 0_usize;
        for &(col_idx, _) in &req_cols {
            let cell = cols.get(col_idx).map(String::as_str).unwrap_or("");
            match classify_cauc_cell(cell) {
                CaucCellState::Regular => regular_count += 1,
                CaucCellState::Irregular => irregular_count += 1,
                CaucCellState::SuspensoLiminar => suspenso_liminar_count += 1,
                CaucCellState::Inapplicable => inapplicable_count += 1,
            }
        }
        let evaluated_count = regular_count + irregular_count + suspenso_liminar_count;
        let get_state = |opt_idx: Option<usize>| -> CaucCellState {
            opt_idx
                .and_then(|i| cols.get(i))
                .map(|s| classify_cauc_cell(s))
                .unwrap_or(CaucCellState::Inapplicable)
        };

        rows.push(CaucMunicipalityRow {
            ibge7: ibge_raw,
            uf: uf_raw.to_ascii_uppercase(),
            regular_count,
            irregular_count,
            suspenso_liminar_count,
            inapplicable_count,
            evaluated_count,
            siope_3_2_3: get_state(col_323),
            siops_3_2_4: get_state(col_324),
            crp_rpps_4_2: get_state(col_42),
        });
    }

    Ok(CaucParsedSnapshot {
        snapshot_date_iso,
        reference_year,
        requirement_columns: req_cols.len(),
        rows,
    })
}

async fn discover_cauc_municipios_urls(client: &reqwest::Client) -> Vec<String> {
    let mut urls = Vec::new();
    if let Ok((st, bytes)) = get_bytes_with_retry(client, CAUC_CKAN_PACKAGE_SHOW_URL, &[], 1).await
        && (200..300).contains(&st)
        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        && let Some(resources) = val.pointer("/result/resources").and_then(Value::as_array)
    {
        for res in resources {
            let fmt = res.get("format").and_then(Value::as_str).unwrap_or("");
            let name = normalize_pt_ascii(res.get("name").and_then(Value::as_str).unwrap_or(""));
            let Some(u) = res.get("url").and_then(Value::as_str) else {
                continue;
            };
            let u_low = u.to_ascii_lowercase();
            if (fmt.eq_ignore_ascii_case("csv") || u_low.ends_with(".csv"))
                && (name.contains("municipio") || u_low.contains("municipios"))
            {
                urls.push(u.to_owned());
            }
        }
    }
    let fb = String::from(CAUC_MUNICIPIOS_FALLBACK_URL);
    if !urls.contains(&fb) {
        urls.push(fb);
    }
    urls
}

fn state_to_regular_flag(st: CaucCellState) -> Option<f64> {
    match st {
        CaucCellState::Regular => Some(1.0),
        CaucCellState::Irregular => Some(0.0),
        CaucCellState::SuspensoLiminar | CaucCellState::Inapplicable => None,
    }
}

pub(crate) fn persist_cauc_snapshot_db(
    db: &CivicSqlDb,
    snapshot: &CaucParsedSnapshot,
    uf_filter: Option<&str>,
    source_url: &str,
    payload_sha256: &str,
) -> StoreResult<(usize, usize, usize, usize)> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let mun_by_ibge: HashMap<String, String> = db
        .query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .filter_map(|r| {
            let tid = r.get_string(0).ok()?;
            let ibge = digits_only(&r.get_string(1).ok()?);
            (ibge.len() == 7).then_some((ibge, tid))
        })
        .collect();

    let now = utc_now_iso();
    let mut matched = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut total_irregular = 0_usize;
    let mut total_liminar = 0_usize;

    db.in_transaction(|tx| {
        let mut sorted_rows: BTreeMap<&str, &CaucMunicipalityRow> = BTreeMap::new();
        for row in &snapshot.rows {
            if let Some(ref uf_req) = norm_uf
                && &row.uf != uf_req
            {
                continue;
            }
            if let Some(tid) = mun_by_ibge.get(&row.ibge7) {
                sorted_rows.insert(tid.as_str(), row);
            }
        }

        for (tid, row) in sorted_rows {
            matched += 1;
            total_irregular += row.irregular_count;
            total_liminar += row.suspenso_liminar_count;

            let mut metrics: Vec<(&str, f64, &str)> = vec![
                ("cauc_requisitos_avaliados_count", row.evaluated_count as f64, "itens"),
                ("cauc_regular_count", row.regular_count as f64, "itens"),
                ("cauc_irregular_count", row.irregular_count as f64, "itens"),
                ("cauc_suspenso_liminar_count", row.suspenso_liminar_count as f64, "itens"),
            ];
            if row.evaluated_count > 0 {
                let pct = (row.regular_count as f64 / row.evaluated_count as f64) * 100.0;
                metrics.push(("cauc_adimplencia_pct", pct, "%"));
            }
            if let Some(f) = state_to_regular_flag(row.siope_3_2_3) {
                metrics.push(("cauc_siope_regular_flag", f, "flag"));
            }
            if let Some(f) = state_to_regular_flag(row.siops_3_2_4) {
                metrics.push(("cauc_siops_regular_flag", f, "flag"));
            }
            if let Some(f) = state_to_regular_flag(row.crp_rpps_4_2) {
                metrics.push(("cauc_crp_rpps_regular_flag", f, "flag"));
            }

            for (key, val, unit) in metrics {
                if let Some(scaled) = checked_scale_metric_x10000(val) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(snapshot.reference_year),
                            SqlParam::from(CAUC_SOURCE_NAME),
                            SqlParam::from(source_url),
                            SqlParam::from(&snapshot.snapshot_date_iso),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            let meta = ProvenanceMeta {
                source_total_records: Some(snapshot.requirement_columns as i64),
                is_truncated: false,
                reference_period: Some(&snapshot.snapshot_date_iso),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                CAUC_SOURCE_CODE,
                CAUC_SOURCE_NAME,
                "ingested",
                Some(snapshot.reference_year),
                row.evaluated_count as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "CAUC ({}): regular={}, irregular={}, suspenso_liminar={}, inaplicavel={} (de {} requisitos).",
                    snapshot.snapshot_date_iso,
                    row.regular_count,
                    row.irregular_count,
                    row.suspenso_liminar_count,
                    row.inapplicable_count,
                    snapshot.requirement_columns
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((matched, indicators_upserted, total_irregular, total_liminar))
}

/// Sincroniza a situação fiscal/constitucional CAUC dos municípios (`data/raw/cauc/cauc_municipios.csv`).
pub async fn sync_cauc_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CaucSyncReport> {
    sync_cauc_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, online).await
}

pub(crate) async fn sync_cauc_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CaucSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "cauc");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar diretório cache CAUC: {e}")))?;
    let cache_path = cache_dir.join("cauc_municipios.csv");

    let (source_url, sha) = if cache_path.is_file()
        && cache_path.metadata().map(|m| m.len() > 1024).unwrap_or(false)
    {
        let h = sha256_file(&cache_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro SHA-256 cache CAUC: {e}")))?;
        (String::from(CAUC_MUNICIPIOS_FALLBACK_URL), h)
    } else if online {
        let client = build_http_client(60)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP CAUC: {e}")))?;
        let candidate_urls = discover_cauc_municipios_urls(&client).await;
        let refs: Vec<&str> = candidate_urls.iter().map(String::as_str).collect();
        match stream_download_to_cache(&client, &refs, &cache_path).await {
            Ok((used_url, h)) => (used_url, h),
            Err(err) => {
                return Ok(CaucSyncReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(CAUC_MUNICIPIOS_FALLBACK_URL),
                    cache_path: None,
                    payload_sha256: None,
                    snapshot_date: String::new(),
                    requirement_columns: 0,
                    rows_parsed: 0,
                    municipalities_matched: 0,
                    indicators_upserted: 0,
                    total_irregular_checks: 0,
                    total_suspenso_liminar_checks: 0,
                    detail: format!("Falha ao baixar CSV CAUC: {err}"),
                });
            }
        }
    } else {
        return Ok(CaucSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(CAUC_MUNICIPIOS_FALLBACK_URL),
            cache_path: None,
            payload_sha256: None,
            snapshot_date: String::new(),
            requirement_columns: 0,
            rows_parsed: 0,
            municipalities_matched: 0,
            indicators_upserted: 0,
            total_irregular_checks: 0,
            total_suspenso_liminar_checks: 0,
            detail: format!("Cache CAUC ausente em {} e modo offline ativo.", cache_path.display()),
        });
    };

    let raw_bytes = std::fs::read(&cache_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cache CAUC: {e}")))?;
    let fallback_yr = i64::from(Utc::now().year());
    let snapshot = parse_cauc_municipios_csv(&raw_bytes, fallback_yr)
        .map_err(StoreError::BadRequest)?;
    let (matched, indicators_upserted, total_irregular, total_liminar) =
        persist_cauc_snapshot_db(db, &snapshot, uf_filter, &source_url, &sha)?;

    Ok(CaucSyncReport {
        status: String::from("ingested"),
        source_url,
        cache_path: Some(cache_path.display().to_string()),
        payload_sha256: Some(sha),
        snapshot_date: snapshot.snapshot_date_iso.clone(),
        requirement_columns: snapshot.requirement_columns,
        rows_parsed: snapshot.rows.len(),
        municipalities_matched: matched,
        indicators_upserted,
        total_irregular_checks: total_irregular,
        total_suspenso_liminar_checks: total_liminar,
        detail: format!(
            "CAUC ({}) ingerido em {matched} municípios ({indicators_upserted} indicadores; {total_irregular} irregulares, {total_liminar} suspensos/liminar).",
            snapshot.snapshot_date_iso
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_four_codd_states_without_conflating_liminar_with_regular() {
        assert_eq!(classify_cauc_cell("04/12/26"), CaucCellState::Regular);
        assert_eq!(classify_cauc_cell("30/01/2027"), CaucCellState::Regular);
        assert_eq!(classify_cauc_cell("!"), CaucCellState::Irregular);
        assert_eq!(classify_cauc_cell("Pendente"), CaucCellState::Irregular);
        assert_eq!(classify_cauc_cell("*"), CaucCellState::SuspensoLiminar);
        assert_eq!(classify_cauc_cell("Suspenso por Liminar"), CaucCellState::SuspensoLiminar);
        assert_eq!(classify_cauc_cell("-"), CaucCellState::Inapplicable);
        assert_eq!(classify_cauc_cell(""), CaucCellState::Inapplicable);
        assert_eq!(classify_cauc_cell("N/A"), CaucCellState::Inapplicable);
    }

    #[test]
    fn parses_cauc_csv_and_persists_codd_indicators() {
        let csv = "\
\"Data da Pesquisa: 04/12/2026\"\n\
\"Tipo de Ente: Municípios\"\n\
\"Abrangência: CNPJ principal dos Entes Federados\"\n\
\"UF\";\"Nome do Ente Federado\";\"Código IBGE\";\"Código SIAFI\";\"Região\";\"População\";\"Fonte\";\"1.1\";\"3.2.3\";\"3.2.4\";\"4.2\";\"5.1\"\n\
\"PE\";\"Recife\";\"2611606\";\"2531\";\"NE\";\"1488920\";;\"04/12/26\";\"30/01/27\";\"!\";\"*\";\"-\"\n\
\"Legenda:\";\"!\";\"Irregular\"\n";
        let parsed = parse_cauc_municipios_csv(csv.as_bytes(), 2026).expect("parse cauc");
        assert_eq!(parsed.snapshot_date_iso, "2026-12-04");
        assert_eq!(parsed.reference_year, 2026);
        assert_eq!(parsed.requirement_columns, 5);
        assert_eq!(parsed.rows.len(), 1);
        let r = &parsed.rows[0];
        assert_eq!(r.regular_count, 2);
        assert_eq!(r.irregular_count, 1);
        assert_eq!(r.suspenso_liminar_count, 1);
        assert_eq!(r.inapplicable_count, 1);
        assert_eq!(r.evaluated_count, 4);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let (matched, upserted, irr, lim) = persist_cauc_snapshot_db(
            &db,
            &parsed,
            None,
            CAUC_MUNICIPIOS_FALLBACK_URL,
            "sha-cauc-test",
        )
        .expect("persist cauc");
        assert_eq!(matched, 1);
        assert_eq!(irr, 1);
        assert_eq!(lim, 1);
        // avaliados, regular, irregular, suspenso_liminar, adimplencia_pct, siope=1, siops=0 (rpps é '*' liminar -> omitido!) = 7
        assert_eq!(upserted, 7);

        let get_val = |k: &str| -> Option<i64> {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .map(|row| row.get_i64(0).unwrap())
        };
        assert_eq!(get_val("cauc_regular_count"), Some(20_000));
        assert_eq!(get_val("cauc_irregular_count"), Some(10_000));
        assert_eq!(get_val("cauc_suspenso_liminar_count"), Some(10_000));
        assert_eq!(get_val("cauc_adimplencia_pct"), Some(500_000)); // 2/4 = 50%
        assert_eq!(get_val("cauc_siope_regular_flag"), Some(10_000));
        assert_eq!(get_val("cauc_siops_regular_flag"), Some(0));
        assert_eq!(get_val("cauc_crp_rpps_regular_flag"), None);
    }
}
