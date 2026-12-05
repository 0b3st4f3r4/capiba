//! Conector Oficial Tesouro Transparente — CAPAG Municípios & Estados 2026 (Eixo A).
//!
//! Descobre via CKAN (`tesourotransparente.gov.br/ckan/api/3/action/package_search?q=capag`),
//! baixa o XLSX oficial dos 5.570 municípios e o CSV oficial dos estados, lê com parser puro-Rust
//! e grava `capag_nota_score` (A=4, B=3, C=2, D=1), `capag_divida_consolidada_brl`,
//! `capag_rcl_brl`, indicadores 1/2/3 e `capag_ranking_cconf` em `territory_indicators`.

use std::collections::HashMap;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};
use crate::common::xlsx::read_xlsx_rows_from_path;
use crate::national::orchestrator::BRAZIL_STATES;

pub const CAPAG_CKAN_SEARCH_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/api/3/action/package_search?q=capag";
pub const CAPAG_MUN_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/9ff93162-409e-48b5-91d9-cf645a47fdfc/resource/9dbb54de-508e-4c25-b10f-f887e214d660/download/capag-municipios-posicao-2026-set-1.xlsx";
pub const CAPAG_ESTADOS_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/f04a675e-4e5a-4e88-98de-acc3e22bf778/resource/dc028412-ceaa-4f2a-94cb-fa02b620dcde/download/planilhacapag2026.csv";

#[derive(Debug, Clone)]
pub struct CapagRecord {
    pub ibge_or_uf: String, // 7-digit IBGE or 2-letter UF
    pub capag_grade: String,
    pub capag_score: Option<f64>, // A=4, B=3, C=2, D=1
    pub divida_consolidada_brl: Option<f64>,
    pub rcl_brl: Option<f64>,
    pub ind1_endividamento: Option<f64>,
    pub ind2_poupanca: Option<f64>,
    pub ind3_liquidez: Option<f64>,
    pub ranking_cconf: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapagSyncReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub states_ingested: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub source_url: String,
}

pub fn capag_grade_to_score(grade: &str) -> Option<f64> {
    let g = grade.trim().to_ascii_uppercase();
    if g.starts_with('A') {
        Some(4.0)
    } else if g.starts_with('B') {
        Some(3.0)
    } else if g.starts_with('C') {
        Some(2.0)
    } else if g.starts_with('D') {
        Some(1.0)
    } else {
        None
    }
}

fn parse_pt_number(raw: Option<&str>) -> Option<f64> {
    let s = raw?.trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("n.d.")
        || s.eq_ignore_ascii_case("nd")
        || s == "-"
    {
        return None;
    }
    let clean = s.replace('%', "").trim().to_owned();
    if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".").parse::<f64>().ok()
    } else if clean.contains(',') {
        clean.replace(',', ".").parse::<f64>().ok()
    } else {
        clean.parse::<f64>().ok()
    }
}

pub(crate) fn parse_capag_municipios_rows(rows: &[Vec<String>]) -> Vec<CapagRecord> {
    let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(r_idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c_idx, val)| (normalize_header_key(val), c_idx))
            .collect();
        if map.keys().any(|k| k.contains("codigo_municipio")) && map.contains_key("capag") {
            Some((r_idx, map))
        } else {
            None
        }
    }) else {
        return Vec::new();
    };

    let find_col = |pred: fn(&str) -> bool| -> Option<usize> {
        headers
            .iter()
            .find_map(|(k, &idx)| pred(k).then_some(idx))
    };
    let i_ibge = find_col(|k| k.contains("codigo_municipio"));
    let i_capag = headers.get("capag").copied();
    let i_dc = find_col(|k| k.contains("divida_consolidada"));
    let i_rcl = find_col(|k| k.contains("receita_corrente_liquida"));
    let i_i1 = find_col(|k| k == "indicador_1" || k.contains("indicador_1_"));
    let i_i2 = find_col(|k| k == "indicador_2" || k.contains("indicador_2_"));
    let i_i3 = find_col(|k| k == "indicador_3" || k.contains("indicador_3_"));
    let i_cconf = find_col(|k| k.contains("ranking_da_cconf") || k.contains("cconf"));

    let mut out = Vec::new();
    for row in rows.iter().skip(hdr_idx + 1) {
        let get = |col: Option<usize>| col.and_then(|i| row.get(i)).map(String::as_str);
        let raw_ibge = get(i_ibge).unwrap_or("").trim();
        let ibge_base = raw_ibge.split('.').next().unwrap_or(raw_ibge);
        let ibge = digits_only(ibge_base);
        if ibge.len() != 7 {
            continue;
        }
        let grade = get(i_capag).unwrap_or("n.d.").trim().to_owned();
        out.push(CapagRecord {
            ibge_or_uf: ibge,
            capag_score: capag_grade_to_score(&grade),
            capag_grade: grade,
            divida_consolidada_brl: parse_pt_number(get(i_dc)),
            rcl_brl: parse_pt_number(get(i_rcl)),
            ind1_endividamento: parse_pt_number(get(i_i1)),
            ind2_poupanca: parse_pt_number(get(i_i2)),
            ind3_liquidez: parse_pt_number(get(i_i3)),
            ranking_cconf: parse_pt_number(get(i_cconf)),
        });
    }
    out
}

pub(crate) fn parse_capag_estados_csv(raw_bytes: &[u8]) -> Vec<CapagRecord> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let delim = detect_csv_delimiter(header);
    let headers: HashMap<String, usize> = parse_delimited_line(header, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |pred: fn(&str) -> bool| -> Option<usize> {
        headers
            .iter()
            .find_map(|(k, &idx)| pred(k).then_some(idx))
    };
    let i_uf = find_col(|k| k == "uf" || k == "sigla_uf" || k == "estado" || k == "ente");
    let i_capag = find_col(|k| k == "capag" || k.contains("nota_capag"));
    let i_i1 = find_col(|k| k.contains("indicador_1"));
    let i_i2 = find_col(|k| k.contains("indicador_2"));
    let i_i3 = find_col(|k| k.contains("indicador_3"));

    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());
        let raw_uf = get(i_uf).unwrap_or("");
        let uf_norm = normalize_pt_ascii(raw_uf);
        let uf_sigla = if raw_uf.trim().len() == 2 && raw_uf.trim().chars().all(|c| c.is_ascii_alphabetic()) {
            Some(raw_uf.trim().to_ascii_uppercase())
        } else {
            BRAZIL_STATES
                .iter()
                .find(|s| normalize_pt_ascii(s.name) == uf_norm)
                .map(|s| String::from(s.uf))
        };
        let Some(uf) = uf_sigla else {
            continue;
        };
        let grade = get(i_capag).unwrap_or("n.d.").to_owned();
        out.push(CapagRecord {
            ibge_or_uf: uf,
            capag_score: capag_grade_to_score(&grade),
            capag_grade: grade,
            divida_consolidada_brl: None,
            rcl_brl: None,
            ind1_endividamento: parse_pt_number(get(i_i1)),
            ind2_poupanca: parse_pt_number(get(i_i2)),
            ind3_liquidez: parse_pt_number(get(i_i3)),
            ranking_cconf: None,
        });
    }
    out
}

fn extract_max_year_in_text(text: &str) -> u32 {
    let mut best = 0_u32;
    let bytes = text.as_bytes();
    for w in bytes.windows(4) {
        if w.iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(w)
            && let Ok(yr) = s.parse::<u32>()
            && (2015..=2035).contains(&yr)
            && yr > best
        {
            best = yr;
        }
    }
    best
}

pub(crate) fn select_latest_capag_urls_from_ckan(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return (None, None);
    };
    let Some(results) = val.pointer("/result/results").and_then(Value::as_array) else {
        return (None, None);
    };

    let mut best_mun: Option<(u32, String, String)> = None; // (year_hint, last_modified, url)
    let mut best_est: Option<(u32, String, String)> = None;

    for pkg in results {
        let pkg_name = pkg.get("name").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let pkg_title = pkg.get("title").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let Some(resources) = pkg.get("resources").and_then(Value::as_array) else {
            continue;
        };
        for res in resources {
            let Some(u) = res.get("url").and_then(Value::as_str) else {
                continue;
            };
            let res_name = res.get("name").and_then(Value::as_str).unwrap_or("").to_lowercase();
            let fmt = res.get("format").and_then(Value::as_str).unwrap_or("").to_uppercase();
            let last_mod = res
                .get("last_modified")
                .or_else(|| res.get("created"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let u_low = u.to_lowercase();
            let yr_hint = extract_max_year_in_text(&format!("{u_low} {res_name} {pkg_title}"))
                .max(extract_max_year_in_text(&last_mod));

            if (pkg_name.contains("municip") || u_low.contains("municip"))
                && (fmt == "XLSX" || u_low.ends_with(".xlsx"))
            {
                let key = (yr_hint, last_mod.clone());
                let replace = best_mun
                    .as_ref()
                    .is_none_or(|(by, bm, _)| key > (*by, bm.clone()));
                if replace {
                    best_mun = Some((yr_hint, last_mod.clone(), u.to_owned()));
                }
            }
            if (pkg_name.contains("estado") || u_low.contains("planilhacapag"))
                && (fmt == "CSV" || u_low.ends_with(".csv"))
            {
                let key = (yr_hint, last_mod.clone());
                let replace = best_est
                    .as_ref()
                    .is_none_or(|(by, bm, _)| key > (*by, bm.clone()));
                if replace {
                    best_est = Some((yr_hint, last_mod, u.to_owned()));
                }
            }
        }
    }
    (best_mun.map(|(_, _, u)| u), best_est.map(|(_, _, u)| u))
}

async fn discover_capag_urls(client: &reqwest::Client) -> (Option<String>, Option<String>) {
    let Ok((status, bytes)) = get_bytes_with_retry(client, CAPAG_CKAN_SEARCH_URL, &[], 1).await
    else {
        return (None, None);
    };
    if !(200..300).contains(&status) {
        return (None, None);
    }
    select_latest_capag_urls_from_ckan(&bytes)
}

pub fn persist_capag_records_db(
    db: &CivicSqlDb,
    mun_records: &[CapagRecord],
    state_records: &[CapagRecord],
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CapagSyncReport> {
    let mun_by_ibge: HashMap<String, String> = db
        .query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let capag_by_ibge: HashMap<&str, &CapagRecord> = mun_records
        .iter()
        .map(|r| (r.ibge_or_uf.as_str(), r))
        .collect();

    let now = utc_now_iso();
    let mut mun_ingested = 0_usize;
    let mut mun_measured_zero = 0_usize;
    let mut states_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 2026, 'Tesouro Transparente — CAPAG 2026 (Oficial)', ?5, ?6)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    db.in_transaction(|tx| {
        for (ibge7, tid) in &mun_by_ibge {
            let Some(rec) = capag_by_ibge.get(ibge7.as_str()) else {
                continue;
            };
            let mut cnt = 0_usize;
            for (key, val_opt, unit) in [
                ("capag_nota_score", rec.capag_score, "nota_1_4"),
                ("capag_divida_consolidada_brl", rec.divida_consolidada_brl, "BRL"),
                ("capag_rcl_brl", rec.rcl_brl, "BRL"),
                ("capag_indicador_1_endividamento", rec.ind1_endividamento, "ratio"),
                ("capag_indicador_2_poupanca", rec.ind2_poupanca, "ratio"),
                ("capag_indicador_3_liquidez", rec.ind3_liquidez, "ratio"),
                ("capag_ranking_cconf", rec.ranking_cconf, "nota"),
            ] {
                if let Some(v) = val_opt {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(crate::common::scale_metric_x10000(v)),
                            SqlParam::from(unit),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                    cnt += 1;
                    indicators_upserted += 1;
                }
            }
            if cnt > 0 {
                mun_ingested += 1;
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "A",
                    "tesouro_capag_2026",
                    "Tesouro Transparente — CAPAG Municípios 2026",
                    "ingested",
                    Some(2026),
                    cnt as i64,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!("CAPAG 2026: nota={} ({cnt} indicadores fiscais ingeridos).", rec.capag_grade),
                    &now,
                )?;
            } else {
                mun_measured_zero += 1;
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "A",
                    "tesouro_capag_2026",
                    "Tesouro Transparente — CAPAG Municípios 2026",
                    "measured_zero",
                    Some(2026),
                    0,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!("CAPAG 2026 publicado com nota '{}' sem indicadores numéricos.", rec.capag_grade),
                    &now,
                )?;
            }
        }

        for st in state_records {
            let st_tid = format!("br-{}", st.ibge_or_uf.to_lowercase());
            let mut cnt = 0_usize;
            for (key, val_opt, unit) in [
                ("capag_nota_score", st.capag_score, "nota_1_4"),
                ("capag_indicador_1_endividamento", st.ind1_endividamento, "ratio"),
                ("capag_indicador_2_poupanca", st.ind2_poupanca, "ratio"),
                ("capag_indicador_3_liquidez", st.ind3_liquidez, "ratio"),
            ] {
                if let Some(v) = val_opt {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(&st_tid),
                            SqlParam::from(key),
                            SqlParam::Int(crate::common::scale_metric_x10000(v)),
                            SqlParam::from(unit),
                            SqlParam::from(CAPAG_ESTADOS_FALLBACK_URL),
                            SqlParam::from(&now),
                        ],
                    )?;
                    cnt += 1;
                    indicators_upserted += 1;
                }
            }
            if cnt > 0 {
                states_ingested += 1;
                upsert_data_provenance_db(
                    tx,
                    &st_tid,
                    "A",
                    "tesouro_capag_2026",
                    "Tesouro Transparente — CAPAG Estados 2026",
                    "ingested",
                    Some(2026),
                    cnt as i64,
                    Some(CAPAG_ESTADOS_FALLBACK_URL),
                    Some(payload_sha256),
                    &format!("CAPAG Estadual 2026: nota={}.", st.capag_grade),
                    &now,
                )?;
            }
        }

        Ok(())
    })?;

    Ok(CapagSyncReport {
        municipalities_checked: mun_by_ibge.len(),
        municipalities_ingested: mun_ingested,
        municipalities_measured_zero: mun_measured_zero,
        states_ingested,
        indicators_upserted,
        payload_sha256: Some(payload_sha256.to_owned()),
        source_url: source_url.to_owned(),
    })
}

/// Sincroniza CAPAG 2026 (Municípios XLSX + Estados CSV) do Tesouro Transparente.
pub async fn sync_capag_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<CapagSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "capag");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache CAPAG: {e}")))?;

    let mun_path = cache_dir.join("capag_municipios_2026.xlsx");
    let est_path = cache_dir.join("capag_estados_2026.csv");

    let mut used_mun_url = String::from(CAPAG_MUN_FALLBACK_URL);
    let mut used_est_url = String::from(CAPAG_ESTADOS_FALLBACK_URL);

    let need_mun = !(mun_path.is_file() && mun_path.metadata().map(|m| m.len() > 100).unwrap_or(false));
    let need_est = !(est_path.is_file() && est_path.metadata().map(|m| m.len() > 20).unwrap_or(false));

    if need_mun || need_est {
        if !online {
            return Err(StoreError::BadRequest(format!(
                "Modo offline sem arquivos CAPAG em {}",
                cache_dir.display()
            )));
        }
        let client = build_http_client(90)
            .map_err(|e| StoreError::BadRequest(format!("Erro HTTP client CAPAG: {e}")))?;
        let (disc_mun, disc_est) = discover_capag_urls(&client).await;
        if let Some(u) = disc_mun {
            used_mun_url = u;
        }
        if let Some(u) = disc_est {
            used_est_url = u;
        }
        if need_mun {
            let (u, _) = stream_download_to_cache(
                &client,
                &[used_mun_url.as_str(), CAPAG_MUN_FALLBACK_URL],
                &mun_path,
            )
            .await
            .map_err(|e| StoreError::BadRequest(format!("Falha download CAPAG Municípios: {e}")))?;
            used_mun_url = u;
        }
        if need_est {
            let _ = stream_download_to_cache(
                &client,
                &[used_est_url.as_str(), CAPAG_ESTADOS_FALLBACK_URL],
                &est_path,
            )
            .await;
        }
    }

    let mut hash_files = vec![mun_path.clone()];
    if est_path.is_file() {
        hash_files.push(est_path.clone());
    }
    let payload_sha = hash_multiple_files(&hash_files).unwrap_or_else(|_| sha256_hex(b"capag"));

    let xlsx_rows = read_xlsx_rows_from_path(&mun_path)?;
    let mun_records = parse_capag_municipios_rows(&xlsx_rows);
    let state_records = if est_path.is_file() {
        let bytes = std::fs::read(&est_path).unwrap_or_default();
        parse_capag_estados_csv(&bytes)
    } else {
        Vec::new()
    };

    persist_capag_records_db(db, &mun_records, &state_records, &payload_sha, &used_mun_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_capag_municipios_and_estados_and_persists_indicators() {
        let xlsx_rows = vec![
            vec![String::from("Tesouro Nacional — CAPAG 2026")],
            vec![
                String::from("Código Município Completo"),
                String::from("2024 - Dívida Consolidada"),
                String::from("2024 - Receita Corrente Líquida"),
                String::from("Indicador 1"),
                String::from("Indicador 2"),
                String::from("Indicador 3"),
                String::from("Ranking da CCONF"),
                String::from("CAPAG"),
            ],
            vec![
                String::from("2611606"),
                String::from("1200000000,50"),
                String::from("6500000000,00"),
                String::from("0,18"),
                String::from("0,88"),
                String::from("0,45"),
                String::from("98,5"),
                String::from("B"),
            ],
        ];
        let mun_recs = parse_capag_municipios_rows(&xlsx_rows);
        assert_eq!(mun_recs.len(), 1);
        assert_eq!(mun_recs[0].capag_score, Some(3.0));
        assert_eq!(mun_recs[0].ranking_cconf, Some(98.5));

        let est_csv = "UF;CAPAG;Indicador 1;Indicador 2;Indicador 3\nPE;B;0,45;0,91;0,30\n";
        let est_recs = parse_capag_estados_csv(est_csv.as_bytes());
        assert_eq!(est_recs.len(), 1);
        assert_eq!(est_recs[0].ibge_or_uf, "PE");
        assert_eq!(est_recs[0].capag_score, Some(3.0));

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

        let rep = persist_capag_records_db(
            &db,
            &mun_recs,
            &est_recs,
            &sha256_hex(b"capag-test"),
            CAPAG_MUN_FALLBACK_URL,
        )
        .expect("persist");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.states_ingested, 1);
        assert_eq!(rep.indicators_upserted, 11);
    }

    #[test]
    fn ckan_discovery_prefers_latest_2026_capag_over_2018() {
        let ckan = br#"{
            "result": {
                "results": [{
                    "name": "capag-municipios",
                    "resources": [
                        {
                            "name": "CAPAG Municipios 2018",
                            "format": "XLSX",
                            "last_modified": "2019-03-01T10:00:00",
                            "url": "https://www.tesourotransparente.gov.br/ckan/dataset/x/capag-municipios---2018.xlsx"
                        },
                        {
                            "name": "CAPAG Municipios 2026 Set",
                            "format": "XLSX",
                            "last_modified": "2026-09-01T10:00:00",
                            "url": "https://www.tesourotransparente.gov.br/ckan/dataset/x/capag-municipios-posicao-2026-set-1.xlsx"
                        }
                    ]
                }]
            }
        }"#;
        let (mun, _) = select_latest_capag_urls_from_ckan(ckan);
        assert_eq!(
            mun.as_deref(),
            Some("https://www.tesourotransparente.gov.br/ckan/dataset/x/capag-municipios-posicao-2026-set-1.xlsx")
        );
    }
}
