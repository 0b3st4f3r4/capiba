//! Conector Oficial Tesouro Transparente — CAPAG Municípios & Estados 2026 (Eixo A).
//!
//! Descobre via CKAN (`tesourotransparente.gov.br/ckan/api/3/action/package_search?q=capag`),
//! baixa o XLSX oficial dos 5.570 municípios e o CSV oficial dos estados, lê com parser puro-Rust
//! e grava `capag_nota_score` (A=4, B=3, C=2, D=1), `capag_divida_consolidada_brl`,
//! `capag_rcl_brl`, indicadores 1/2/3 e `capag_ranking_cconf` em `territory_indicators`.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_db, upsert_data_provenance_with_meta_db,
};
use chrono::Datelike;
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
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, parse_decimal_to_cents,
};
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
    /// Nota ordinal CAPAG (A=4, B=3, C=2, D=1) — estritamente `ScaleKind::Ordinal` (nunca agregar por média aritmética).
    pub capag_score: Option<f64>,
    pub divida_consolidada_cents: Option<i128>,
    pub rcl_cents: Option<i128>,
    pub ind1_endividamento: Option<f64>,
    pub ind2_poupanca: Option<f64>,
    pub ind3_liquidez: Option<f64>,
    pub ranking_cconf: Option<f64>,
    /// Nota ordinal ICF (A=5, B=4, C=3, D=2, E=1) — estritamente `ScaleKind::Ordinal` (nunca multiplicador cardinal de variância).
    pub icf_grade: Option<f64>,
    pub icf_sem_nota_flag: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapagDatalakeMetric {
    pub ibge7: String,
    pub reference_year: i64,
    pub metric_key: &'static str,
    pub value_cents: i128,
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
    match grade.trim().to_ascii_uppercase().as_str() {
        "A+" | "A" => Some(4.0),
        "B+" | "B" => Some(3.0),
        "C" => Some(2.0),
        "D" => Some(1.0),
        _ => None,
    }
}

/// Retorna `1.0` para graus CAPAG+ (`A+`, `B+`), `0.0` para graus regulares (`A`, `B`, `C`, `D`)
/// e `None` para tokens ausentes/inválidos (`"Ausente"`, `"Cancelado"`, `"Desclassificado"`, `"n.d."`).
pub fn capag_grade_plus_flag(grade: &str) -> Option<f64> {
    match grade.trim().to_ascii_uppercase().as_str() {
        "A+" | "B+" => Some(1.0),
        "A" | "B" | "C" | "D" => Some(0.0),
        _ => None,
    }
}

/// Converte nota oficial ICF (Qualidade da Informação Contábil e Fiscal — `A..=E` ou `Aicf..=Eicf`)
/// para escala estritamente ordinal `ScaleKind::Ordinal` (`5.0..=1.0`, `unit = "nota_ordinal_1_5"`).
/// Nunca deve ser usada como multiplicador cardinal de variância ou média aritmética.
pub fn icf_grade_to_ordinal(raw: &str) -> Option<f64> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "A" | "AICF" => Some(5.0),
        "B" | "BICF" => Some(4.0),
        "C" | "CICF" => Some(3.0),
        "D" | "DICF" => Some(2.0),
        "E" | "EICF" => Some(1.0),
        _ => None,
    }
}

/// Retorna `1.0` quando ICF é explicitamente `"Sem ICF"`, `0.0` quando há nota ordinal (`A..=E`),
/// e `None` quando a coluna está ausente, vazia, `"n.d."` ou contém score numérico legado.
pub fn icf_sem_nota_flag(raw: &str) -> Option<f64> {
    if icf_grade_to_ordinal(raw).is_some() {
        return Some(0.0);
    }
    let norm = normalize_pt_ascii(raw);
    if norm == "sem icf" || norm == "sem_icf" || norm == "semicf" {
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
    let i_icf = find_col(|k| {
        k == "icf"
            || k.contains("ranking_icf")
            || k.contains("nota_icf")
            || k.contains("qualidade_da_informacao_contabil")
    })
    .or(i_cconf);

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
        let raw_icf = get(i_icf).unwrap_or("");
        out.push(CapagRecord {
            ibge_or_uf: ibge,
            capag_score: capag_grade_to_score(&grade),
            capag_grade: grade,
            divida_consolidada_cents: get(i_dc).and_then(parse_decimal_to_cents),
            rcl_cents: get(i_rcl).and_then(parse_decimal_to_cents),
            ind1_endividamento: parse_pt_number(get(i_i1)),
            ind2_poupanca: parse_pt_number(get(i_i2)),
            ind3_liquidez: parse_pt_number(get(i_i3)),
            ranking_cconf: parse_pt_number(get(i_cconf)),
            icf_grade: icf_grade_to_ordinal(raw_icf),
            icf_sem_nota_flag: icf_sem_nota_flag(raw_icf),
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
    let i_icf = find_col(|k| {
        k == "icf"
            || k.contains("ranking_icf")
            || k.contains("nota_icf")
            || k.contains("ranking_da_cconf")
            || k.contains("qualidade_da_informacao_contabil")
    });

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
        let raw_icf = get(i_icf).unwrap_or("");
        out.push(CapagRecord {
            ibge_or_uf: uf,
            capag_score: capag_grade_to_score(&grade),
            capag_grade: grade,
            divida_consolidada_cents: None,
            rcl_cents: None,
            ind1_endividamento: parse_pt_number(get(i_i1)),
            ind2_poupanca: parse_pt_number(get(i_i2)),
            ind3_liquidez: parse_pt_number(get(i_i3)),
            ranking_cconf: None,
            icf_grade: icf_grade_to_ordinal(raw_icf),
            icf_sem_nota_flag: icf_sem_nota_flag(raw_icf),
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

fn extract_xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let pat = format!("{name}={quote}");
        if let Some(pos) = tag.find(&pat) {
            let rest = &tag[pos + pat.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(&rest[..end]);
            }
        }
    }
    None
}

fn unescape_xml_text(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn col_ref_to_idx(cell_ref: &str) -> Option<usize> {
    let mut col = 0_usize;
    let mut any = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            any = true;
            col = col * 26 + usize::from(b.to_ascii_uppercase() - b'A') + 1;
        } else {
            break;
        }
    }
    any.then(|| col.saturating_sub(1))
}

fn extract_t_segments(slice: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    while let Some(rel) = slice[pos..].find("<t") {
        let s = pos + rel;
        let next = slice[s + 2..].chars().next();
        if !next.is_some_and(|c| c == '>' || c.is_ascii_whitespace()) {
            pos = s + 2;
            continue;
        }
        let Some(gt) = slice[s..].find('>') else {
            break;
        };
        if slice[s..s + gt + 1].ends_with("/>") {
            pos = s + gt + 1;
            continue;
        }
        let t_start = s + gt + 1;
        let Some(close) = slice[t_start..].find("</t>") else {
            break;
        };
        out.push_str(&unescape_xml_text(&slice[t_start..t_start + close]));
        pos = t_start + close + 4;
    }
    out
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("<si") {
        let s = pos + rel;
        let next = xml[s + 3..].chars().next();
        if !next.is_some_and(|c| c == '>' || c.is_ascii_whitespace()) {
            pos = s + 3;
            continue;
        }
        let Some(gt) = xml[s..].find('>') else {
            break;
        };
        let b_start = s + gt + 1;
        let Some(end) = xml[b_start..].find("</si>") else {
            break;
        };
        out.push(extract_t_segments(&xml[b_start..b_start + end]));
        pos = b_start + end + 5;
    }
    out
}

fn parse_xlsx_sheet_rows(xml: &str, shared_strings: &[String]) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut rpos = 0;
    while let Some(r_rel) = xml[rpos..].find("<row") {
        let rs = rpos + r_rel;
        if !xml[rs + 4..]
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            rpos = rs + 4;
            continue;
        }
        let Some(gt) = xml[rs..].find('>') else {
            break;
        };
        if xml[rs..rs + gt + 1].ends_with("/>") {
            rpos = rs + gt + 1;
            continue;
        }
        let b_start = rs + gt + 1;
        let Some(end) = xml[b_start..].find("</row>") else {
            break;
        };
        let row_body = &xml[b_start..b_start + end];
        rpos = b_start + end + 6;

        let mut row = Vec::new();
        let mut cpos = 0;
        let mut fallback_col = 0_usize;
        while let Some(c_rel) = row_body[cpos..].find("<c") {
            let cs = cpos + c_rel;
            if !row_body[cs + 2..]
                .chars()
                .next()
                .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
            {
                cpos = cs + 2;
                continue;
            }
            let Some(c_gt) = row_body[cs..].find('>') else {
                break;
            };
            let open = &row_body[cs..cs + c_gt + 1];
            let c_type = extract_xml_attr(open, "t").unwrap_or("");
            let col_idx = extract_xml_attr(open, "r")
                .and_then(col_ref_to_idx)
                .unwrap_or(fallback_col);
            fallback_col = col_idx + 1;
            if open.ends_with("/>") {
                cpos = cs + c_gt + 1;
                continue;
            }
            let cb_start = cs + c_gt + 1;
            let Some(cb_end) = row_body[cb_start..].find("</c>") else {
                break;
            };
            let cell_body = &row_body[cb_start..cb_start + cb_end];
            cpos = cb_start + cb_end + 4;

            let val = match c_type {
                "s" => cell_body
                    .find("<v>")
                    .and_then(|vs| {
                        let s = vs + 3;
                        cell_body[s..].find("</v>").map(|ve| &cell_body[s..s + ve])
                    })
                    .and_then(|idx| idx.trim().parse::<usize>().ok())
                    .and_then(|idx| shared_strings.get(idx).cloned())
                    .unwrap_or_default(),
                "inlineStr" => extract_t_segments(cell_body),
                _ => cell_body
                    .find("<v>")
                    .and_then(|vs| {
                        let s = vs + 3;
                        cell_body[s..]
                            .find("</v>")
                            .map(|ve| unescape_xml_text(&cell_body[s..s + ve]))
                    })
                    .unwrap_or_default(),
            };
            if row.len() <= col_idx {
                row.resize(col_idx + 1, String::new());
            }
            row[col_idx] = val.trim().to_owned();
        }
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn find_sheet_path_by_name<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    target_sheet_name: &str,
) -> Option<String> {
    let mut wb_xml = String::new();
    archive.by_name("xl/workbook.xml").ok()?.read_to_string(&mut wb_xml).ok()?;

    let target_norm = normalize_pt_ascii(target_sheet_name);
    let mut wanted_rid: Option<String> = None;
    let mut pos = 0;
    while let Some(rel) = wb_xml[pos..].find("<sheet ") {
        let s = pos + rel;
        let Some(gt) = wb_xml[s..].find('>') else {
            break;
        };
        let tag = &wb_xml[s..s + gt + 1];
        pos = s + gt + 1;
        if let Some(name) = extract_xml_attr(tag, "name")
            && normalize_pt_ascii(name) == target_norm
        {
            wanted_rid = extract_xml_attr(tag, "r:id").map(ToOwned::to_owned);
            break;
        }
    }
    let rid = wanted_rid?;

    let mut rels_xml = String::new();
    archive
        .by_name("xl/_rels/workbook.xml.rels")
        .ok()?
        .read_to_string(&mut rels_xml)
        .ok()?;
    let mut rpos = 0;
    while let Some(rel) = rels_xml[rpos..].find("<Relationship ") {
        let s = rpos + rel;
        let Some(gt) = rels_xml[s..].find('>') else {
            break;
        };
        let tag = &rels_xml[s..s + gt + 1];
        rpos = s + gt + 1;
        if extract_xml_attr(tag, "Id") == Some(rid.as_str())
            && let Some(t) = extract_xml_attr(tag, "Target")
        {
            let clean = t.trim_start_matches('/');
            return Some(if clean.starts_with("xl/") {
                clean.to_owned()
            } else {
                format!("xl/{clean}")
            });
        }
    }
    None
}

pub(crate) fn read_capag_datalake_rows_from_path(path: &Path) -> StoreResult<Vec<Vec<String>>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir XLSX CAPAG '{}': {e}", path.display()))
    })?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| StoreError::BadRequest(format!("XLSX CAPAG inválido: {e}")))?;

    let Some(sheet_path) = find_sheet_path_by_name(&mut archive, "Datalake") else {
        return Ok(Vec::new());
    };

    let mut shared_strings = Vec::new();
    if let Ok(mut ss_file) = archive.by_name("xl/sharedStrings.xml") {
        let mut buf = String::new();
        ss_file
            .read_to_string(&mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler sharedStrings.xml: {e}")))?;
        shared_strings = parse_xlsx_shared_strings(&buf);
    }

    let mut sheet_xml = String::new();
    archive
        .by_name(&sheet_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir '{sheet_path}': {e}")))?
        .read_to_string(&mut sheet_xml)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler '{sheet_path}': {e}")))?;

    Ok(parse_xlsx_sheet_rows(&sheet_xml, &shared_strings))
}

#[derive(Default)]
struct DatalakeYearCols {
    divida_consolidada: Option<usize>,
    rcl: Option<usize>,
    caixa_bruta_nv: Option<usize>,
    caixa_liquida_total: Option<usize>,
    rap_proc_ant: Option<usize>,
    rap_proc_ex: Option<usize>,
    rap_nao_proc: Option<usize>,
    demais_obrig_nv: Option<usize>,
    despesas_correntes: Option<usize>,
    receitas_correntes: Option<usize>,
}

/// Faz parsing da aba `Datalake` do XLSX CAPAG (`5.570` municípios, séries fiscais 2021–2025) em centavos `i128`.
pub(crate) fn parse_capag_datalake_rows(rows: &[Vec<String>]) -> Vec<CapagDatalakeMetric> {
    let Some(hdr) = rows.first() else {
        return Vec::new();
    };
    let mut id_ente_col: Option<usize> = None;
    let mut cols_by_year: HashMap<i64, DatalakeYearCols> = HashMap::new();

    for (idx, raw_col) in hdr.iter().enumerate() {
        let norm = normalize_pt_ascii(raw_col);
        let low = raw_col.to_ascii_lowercase();
        if norm == "id ente"
            || norm == "codigo municipio"
            || norm.contains("codigo municipio")
            || raw_col.eq_ignore_ascii_case("ID_ENTE")
        {
            id_ente_col = Some(idx);
            continue;
        }
        if raw_col.len() < 4 || !raw_col.as_bytes()[..4].iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(yr) = raw_col[..4].parse::<i64>() else {
            continue;
        };
        if !(2021..=2026).contains(&yr) {
            continue;
        }
        let yc = cols_by_year.entry(yr).or_default();
        if (2024..=2025).contains(&yr)
            && norm.contains("dividaconsolidada")
            && norm.contains("divida consolidada")
            && norm.contains("dc")
        {
            yc.divida_consolidada = Some(idx);
        } else if (2024..=2025).contains(&yr)
            && norm.contains("rgf2receitacorrenteliquida")
            && norm.contains("receita corrente liquida")
            && norm.contains("rcl")
        {
            yc.rcl = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("disponibilidadedecaixabruta")
            && norm.contains("total dos recursos nao vinculados")
        {
            yc.caixa_bruta_nv = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("disponibilidadedecaixaliquida")
            && norm.contains("total")
            && norm.contains("i ii iii")
        {
            yc.caixa_liquida_total = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("restosapagarliquidadosenaopagosdeexerciciosanteriores")
            && norm.contains("total dos recursos nao vinculados")
        {
            yc.rap_proc_ant = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("restosapagarliquidadosenaopagosdoexercicio")
            && norm.contains("total dos recursos nao vinculados")
        {
            yc.rap_proc_ex = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("restosapagarempenhadosenaoliquidadosdeexerciciosanteriores")
            && norm.contains("total dos recursos nao vinculados")
        {
            yc.rap_nao_proc = Some(idx);
        } else if (2023..=2025).contains(&yr)
            && norm.contains("demaisobrigacoesfinanceiras")
            && norm.contains("total dos recursos nao vinculados")
        {
            yc.demais_obrig_nv = Some(idx);
        } else if low.contains("do3.0.00.00.00.00") && norm.contains("despesas empenhadas") {
            yc.despesas_correntes = Some(idx);
        } else if low.contains("ro1.0.0.0.00.0.0") && norm.contains("receitas brutas realizadas") {
            yc.receitas_correntes = Some(idx);
        }
    }

    let Some(i_ente) = id_ente_col else {
        return Vec::new();
    };
    let mut years: Vec<i64> = cols_by_year.keys().copied().collect();
    years.sort_unstable();

    let mut out = Vec::new();
    for row in rows.iter().skip(1) {
        let raw_ibge = row.get(i_ente).map(String::as_str).unwrap_or("").trim();
        let ibge_base = raw_ibge.split('.').next().unwrap_or(raw_ibge);
        let ibge7 = digits_only(ibge_base);
        if ibge7.len() != 7 {
            continue;
        }
        let get_cents = |col: Option<usize>| -> Option<i128> {
            col.and_then(|c| row.get(c)).and_then(|v| parse_decimal_to_cents(v))
        };

        for &yr in &years {
            let yc = &cols_by_year[&yr];
            for (key, val_opt) in [
                ("capag_divida_consolidada_brl", get_cents(yc.divida_consolidada)),
                ("capag_rcl_brl", get_cents(yc.rcl)),
                ("capag_caixa_bruta_nao_vinculada_brl", get_cents(yc.caixa_bruta_nv)),
                ("capag_caixa_liquida_total_brl", get_cents(yc.caixa_liquida_total)),
                ("capag_restos_a_pagar_nao_proc_brl", get_cents(yc.rap_nao_proc)),
                ("capag_demais_obrigacoes_fin_brl", get_cents(yc.demais_obrig_nv)),
                ("capag_despesas_correntes_brl", get_cents(yc.despesas_correntes)),
                ("capag_receitas_correntes_brl", get_cents(yc.receitas_correntes)),
            ] {
                if let Some(cents) = val_opt {
                    out.push(CapagDatalakeMetric {
                        ibge7: ibge7.clone(),
                        reference_year: yr,
                        metric_key: key,
                        value_cents: cents,
                    });
                }
            }

            let proc_ant = get_cents(yc.rap_proc_ant);
            let proc_ex = get_cents(yc.rap_proc_ex);
            if (proc_ant.is_some() || proc_ex.is_some())
                && let Some(sum_cents) = proc_ant.unwrap_or(0).checked_add(proc_ex.unwrap_or(0))
            {
                out.push(CapagDatalakeMetric {
                    ibge7: ibge7.clone(),
                    reference_year: yr,
                    metric_key: "capag_restos_a_pagar_proc_brl",
                    value_cents: sum_cents,
                });
            }
        }
    }
    out
}

pub fn persist_capag_records_db(
    db: &CivicSqlDb,
    mun_records: &[CapagRecord],
    state_records: &[CapagRecord],
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CapagSyncReport> {
    persist_capag_records_with_datalake_db(
        db,
        mun_records,
        state_records,
        &[],
        payload_sha256,
        source_url,
    )
}

pub fn persist_capag_records_with_datalake_db(
    db: &CivicSqlDb,
    mun_records: &[CapagRecord],
    state_records: &[CapagRecord],
    datalake_metrics: &[CapagDatalakeMetric],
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
    let detected_yr = i64::from(extract_max_year_in_text(source_url));
    let capag_ref_year = if (2018..=2050).contains(&detected_yr) {
        detected_yr
    } else {
        i64::from(chrono::Utc::now().year()).max(2026)
    };
    let capag_mun_src_name = format!("Tesouro Transparente — CAPAG {capag_ref_year} (Oficial)");
    let capag_mun_prov_label = format!("Tesouro Transparente — CAPAG Municípios {capag_ref_year}");
    let capag_est_prov_label = format!("Tesouro Transparente — CAPAG Estados {capag_ref_year}");

    let mut mun_ingested = 0_usize;
    let mun_measured_zero = 0_usize;
    let mut states_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    let datalake_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, 'BRL', ?4, 'Tesouro Transparente — CAPAG Datalake (Oficial)', ?5, ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            source_url = excluded.source_url,
            is_provisional = excluded.is_provisional,
            reference_period = excluded.reference_period,
            updated_at = excluded.updated_at";

    db.in_transaction(|tx| {
        for (ibge7, tid) in &mun_by_ibge {
            let Some(rec) = capag_by_ibge.get(ibge7.as_str()) else {
                continue;
            };
            let mut cnt = 0_usize;
            for (key, cents_opt) in [
                ("capag_divida_consolidada_brl", rec.divida_consolidada_cents),
                ("capag_rcl_brl", rec.rcl_cents),
            ] {
                if let Some(scaled) = cents_opt.and_then(checked_cents_to_x10000) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from("BRL"),
                            SqlParam::Int(capag_ref_year),
                            SqlParam::from(&capag_mun_src_name),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                    cnt += 1;
                    indicators_upserted += 1;
                }
            }
            let plus_flag = capag_grade_plus_flag(&rec.capag_grade);
            for (key, val_opt, unit) in [
                ("capag_nota_score", rec.capag_score, "nota_1_4"),
                ("capag_plus_flag", plus_flag, "flag"),
                ("capag_indicador_1_endividamento", rec.ind1_endividamento, "ratio"),
                ("capag_indicador_2_poupanca", rec.ind2_poupanca, "ratio"),
                ("capag_indicador_3_liquidez", rec.ind3_liquidez, "ratio"),
                ("capag_ranking_cconf", rec.ranking_cconf, "nota"),
                ("siconfi_icf_grade_ordinal", rec.icf_grade, "nota_ordinal_1_5"),
                ("siconfi_icf_sem_nota_flag", rec.icf_sem_nota_flag, "flag"),
            ] {
                if let Some(scaled) = val_opt.and_then(checked_scale_metric_x10000) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(capag_ref_year),
                            SqlParam::from(&capag_mun_src_name),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                    cnt += 1;
                    indicators_upserted += 1;
                }
            }
            let missing_core = [
                rec.capag_score.is_none(),
                rec.ind1_endividamento.is_none(),
                rec.ind2_poupanca.is_none(),
                rec.ind3_liquidez.is_none(),
                rec.ranking_cconf.is_none(),
            ]
            .into_iter()
            .filter(|&b| b)
            .count();
            if cnt > 0 {
                mun_ingested += 1;
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "A",
                    "tesouro_capag_2026",
                    &capag_mun_prov_label,
                    "ingested",
                    Some(capag_ref_year),
                    cnt as i64,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!(
                        "CAPAG {capag_ref_year}: nota={} ({cnt} indicadores presentes, {missing_core} ausentes/n.d.).",
                        rec.capag_grade
                    ),
                    &now,
                )?;
            } else {
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "A",
                    "tesouro_capag_2026",
                    &capag_mun_prov_label,
                    "source_unavailable",
                    Some(capag_ref_year),
                    0,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!(
                        "CAPAG {capag_ref_year} publicado com nota '{}' sem indicadores numéricos ({missing_core} ausentes/n.d.).",
                        rec.capag_grade
                    ),
                    &now,
                )?;
            }
        }

        let mut datalake_stats_by_tid: HashMap<String, (i64, i64, i64)> = HashMap::new();
        for dm in datalake_metrics {
            let Some(tid) = mun_by_ibge.get(&dm.ibge7) else {
                continue;
            };
            let Some(scaled) = checked_cents_to_x10000(dm.value_cents) else {
                continue;
            };
            let yr_str = dm.reference_year.to_string();
            let is_prov = if dm.reference_year >= capag_ref_year - 1 { 1 } else { 0 };
            tx.execute(
                datalake_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from(dm.metric_key),
                    SqlParam::Int(scaled),
                    SqlParam::Int(dm.reference_year),
                    SqlParam::from(source_url),
                    SqlParam::Int(is_prov),
                    SqlParam::from(&yr_str),
                    SqlParam::from(&now),
                ],
            )?;
            indicators_upserted += 1;
            let entry = datalake_stats_by_tid
                .entry(tid.clone())
                .or_insert((dm.reference_year, dm.reference_year, 0));
            entry.0 = entry.0.min(dm.reference_year);
            entry.1 = entry.1.max(dm.reference_year);
            entry.2 += 1;
        }
        for (tid, (min_yr, max_yr, cnt)) in &datalake_stats_by_tid {
            let period_str = if min_yr == max_yr {
                max_yr.to_string()
            } else {
                format!("{min_yr}..{max_yr}")
            };
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt),
                is_truncated: false,
                reference_period: Some(&period_str),
                is_provisional: *max_yr >= capag_ref_year - 1,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tesouro_capag_datalake",
                "Tesouro Transparente — CAPAG Datalake (Oficial)",
                "ingested",
                Some(*max_yr),
                *cnt,
                Some(source_url),
                Some(payload_sha256),
                &format!("CAPAG Datalake {period_str}: {cnt} estoques e fluxos fiscais em centavos exatos."),
                &now,
                &meta,
            )?;
        }

        for st in state_records {
            let st_tid = format!("br-{}", st.ibge_or_uf.to_lowercase());
            let mut cnt = 0_usize;
            let st_plus_flag = capag_grade_plus_flag(&st.capag_grade);
            for (key, val_opt, unit) in [
                ("capag_nota_score", st.capag_score, "nota_1_4"),
                ("capag_plus_flag", st_plus_flag, "flag"),
                ("capag_indicador_1_endividamento", st.ind1_endividamento, "ratio"),
                ("capag_indicador_2_poupanca", st.ind2_poupanca, "ratio"),
                ("capag_indicador_3_liquidez", st.ind3_liquidez, "ratio"),
                ("siconfi_icf_grade_ordinal", st.icf_grade, "nota_ordinal_1_5"),
                ("siconfi_icf_sem_nota_flag", st.icf_sem_nota_flag, "flag"),
            ] {
                if let Some(scaled) = val_opt.and_then(checked_scale_metric_x10000) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(&st_tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(capag_ref_year),
                            SqlParam::from(&capag_mun_src_name),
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
                    &capag_est_prov_label,
                    "ingested",
                    Some(capag_ref_year),
                    cnt as i64,
                    Some(CAPAG_ESTADOS_FALLBACK_URL),
                    Some(payload_sha256),
                    &format!("CAPAG Estadual {capag_ref_year}: nota={}.", st.capag_grade),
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
    let datalake_rows = read_capag_datalake_rows_from_path(&mun_path)?;
    let datalake_metrics = parse_capag_datalake_rows(&datalake_rows);
    let state_records = if est_path.is_file() {
        let bytes = std::fs::read(&est_path).unwrap_or_default();
        parse_capag_estados_csv(&bytes)
    } else {
        Vec::new()
    };

    persist_capag_records_with_datalake_db(
        db,
        &mun_records,
        &state_records,
        &datalake_metrics,
        &payload_sha,
        &used_mun_url,
    )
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
        assert_eq!(rep.indicators_upserted, 13);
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

    #[test]
    fn parses_datalake_fiscal_stocks_in_exact_cents_including_large_and_negative() {
        let rows = vec![
            vec![
                String::from("ID_ENTE"),
                String::from("2021DO3.0.00.00.00.00Despesas Empenhadas3.0.00.00.00 - Despesas Correntes"),
                String::from("2021RO1.0.0.0.00.0.0Receitas Brutas Realizadas1.0.0.0.00.0.0 - Receitas Correntes"),
                String::from("2024DividaConsolidadaÚltimo PeríodoDÍVIDA CONSOLIDADA - DC (I)"),
                String::from("2024RGF2ReceitaCorrenteLiquidaÚltimo PeríodoRECEITA CORRENTE LÍQUIDA - RCL (IV)"),
                String::from("2024DisponibilidadeDeCaixaBrutaDISPONIBILIDADE DE CAIXA BRUTA (a)TOTAL DOS RECURSOS NÃO VINCULADOS (I)"),
                String::from("2024DisponibilidadeDeCaixaLiquidaDISPONIBILIDADE DE CAIXA LÍQUIDA (ANTES DA INSCRIÇÃO EM RESTOS A PAGAR NÃO PROCESSADOS DO EXERCÍCIO) (g)=(a-(b+c+d+e)-f)TOTAL (IV) = (I + II + III)"),
                String::from("2024RestosAPagarLiquidadosENaoPagosDeExerciciosAnterioresDe Exercícios Anteriores (b)TOTAL DOS RECURSOS NÃO VINCULADOS (I)"),
                String::from("2024RestosAPagarLiquidadosENaoPagosDoExercicioDo Exercício (c)TOTAL DOS RECURSOS NÃO VINCULADOS (I)"),
                String::from("2024RestosAPagarEmpenhadosENaoLiquidadosDeExerciciosAnterioresRestos a Pagar Empenhados e Não Liquidados de Exercícios Anteriores (d)TOTAL DOS RECURSOS NÃO VINCULADOS (I)"),
                String::from("2024DemaisObrigacoesFinanceirasDemais Obrigações Financeiras (e)TOTAL DOS RECURSOS NÃO VINCULADOS (I)"),
                String::from("2025DividaConsolidadaÚltimo PeríodoDÍVIDA CONSOLIDADA - DC (I)"),
            ],
            vec![
                String::from("3550308"),
                String::from("1000000000.25"),
                String::from("1200000000.50"),
                String::from("1.500.000.000.000,51"),
                String::from("95000000000.00"),
                String::from("2500000000.00"),
                String::from("-1250000.75"),
                String::from("100.10"),
                String::from("200.25"),
                String::from("300.00"),
                String::from("n.d."),
                String::from("NaN"),
            ],
        ];
        let parsed = parse_capag_datalake_rows(&rows);
        let find = |yr: i64, key: &str| {
            parsed
                .iter()
                .find(|m| m.reference_year == yr && m.metric_key == key)
                .map(|m| m.value_cents)
        };
        assert_eq!(find(2021, "capag_despesas_correntes_brl"), Some(100_000_000_025));
        assert_eq!(find(2021, "capag_receitas_correntes_brl"), Some(120_000_000_050));
        assert_eq!(
            find(2024, "capag_divida_consolidada_brl"),
            Some(150_000_000_000_051)
        );
        assert_eq!(find(2024, "capag_caixa_liquida_total_brl"), Some(-125_000_075));
        assert_eq!(find(2024, "capag_restos_a_pagar_proc_brl"), Some(30_035));
        assert_eq!(find(2024, "capag_restos_a_pagar_nao_proc_brl"), Some(30_000));
        assert_eq!(find(2024, "capag_demais_obrigacoes_fin_brl"), None);
        assert_eq!(find(2025, "capag_divida_consolidada_brl"), None);

        // Verifica ano dinâmico (2027) e distinção de lacunas parciais na proveniência
        let partial_recs = vec![CapagRecord {
            ibge_or_uf: String::from("3550308"),
            capag_grade: String::from("B"),
            capag_score: Some(3.0),
            divida_consolidada_cents: None,
            rcl_cents: None,
            ind1_endividamento: Some(0.15),
            ind2_poupanca: None,
            ind3_liquidez: None,
            ranking_cconf: None,
            icf_grade: None,
            icf_sem_nota_flag: None,
        }];
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-sp', 'br', 'state', 'São Paulo', '35', '2026-01-01T00:00:00Z'),
                        ('br-sp-sao-paulo', 'br-sp', 'municipality', 'São Paulo', '3550308', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");
        persist_capag_records_with_datalake_db(
            &db,
            &partial_recs,
            &[],
            &parsed,
            "sha2027",
            "https://www.tesourotransparente.gov.br/capag-municipios-2027.xlsx",
        )
        .expect("persist 2027");
        let prov = db
            .query_rows(
                "SELECT reference_year, detail FROM territory_data_provenance WHERE territory_id = 'br-sp-sao-paulo' AND source_code = 'tesouro_capag_2026'",
                &[],
            )
            .unwrap();
        assert_eq!(prov[0].get_i64(0).unwrap(), 2027);
        assert!(prov[0].get_string(1).unwrap().contains("3 ausentes/n.d."));
    }

    #[test]
    fn capag_grade_rejects_ausente_cancelado_preserves_plus_flag_and_marks_nd_unavailable() {
        assert_eq!(capag_grade_to_score("A+"), Some(4.0));
        assert_eq!(capag_grade_to_score("A"), Some(4.0));
        assert_eq!(capag_grade_to_score("B+"), Some(3.0));
        assert_eq!(capag_grade_to_score("B"), Some(3.0));
        assert_eq!(capag_grade_to_score("C"), Some(2.0));
        assert_eq!(capag_grade_to_score("D"), Some(1.0));
        assert_eq!(capag_grade_to_score("Ausente"), None);
        assert_eq!(capag_grade_to_score("Cancelado"), None);
        assert_eq!(capag_grade_to_score("Desclassificado"), None);
        assert_eq!(capag_grade_to_score("n.d."), None);

        assert_eq!(capag_grade_plus_flag("A+"), Some(1.0));
        assert_eq!(capag_grade_plus_flag("B+"), Some(1.0));
        assert_eq!(capag_grade_plus_flag("A"), Some(0.0));
        assert_eq!(capag_grade_plus_flag("C"), Some(0.0));
        assert_eq!(capag_grade_plus_flag("Ausente"), None);

        let xlsx_rows = vec![
            vec![
                String::from("Código Município Completo"),
                String::from("CAPAG"),
            ],
            vec![String::from("2611606"), String::from("A+")],
            vec![String::from("2609600"), String::from("Ausente")],
        ];
        let mun_recs = parse_capag_municipios_rows(&xlsx_rows);
        assert_eq!(mun_recs[0].capag_score, Some(4.0));
        assert_eq!(mun_recs[1].capag_score, None);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_capag_records_db(&db, &mun_recs, &[], "sha-capag-plus", CAPAG_MUN_FALLBACK_URL)
            .expect("persist");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.municipalities_measured_zero, 0);

        let recife_score: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'capag_nota_score'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        let recife_plus: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'capag_plus_flag'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_score, 40_000);
        assert_eq!(recife_plus, 10_000);

        let olinda_status: String = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-olinda' AND source_code = 'tesouro_capag_2026'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_status, "source_unavailable");
    }

    #[test]
    fn parses_and_persists_siconfi_icf_ordinal_grades_and_sem_icf_flag() {
        assert_eq!(icf_grade_to_ordinal("A"), Some(5.0));
        assert_eq!(icf_grade_to_ordinal("B"), Some(4.0));
        assert_eq!(icf_grade_to_ordinal("C"), Some(3.0));
        assert_eq!(icf_grade_to_ordinal("D"), Some(2.0));
        assert_eq!(icf_grade_to_ordinal("E"), Some(1.0));
        assert_eq!(icf_grade_to_ordinal("Aicf"), Some(5.0));
        assert_eq!(icf_grade_to_ordinal("Bicf"), Some(4.0));
        assert_eq!(icf_grade_to_ordinal("Cicf"), Some(3.0));
        assert_eq!(icf_grade_to_ordinal("Dicf"), Some(2.0));
        assert_eq!(icf_grade_to_ordinal("Eicf"), Some(1.0));
        assert_eq!(icf_grade_to_ordinal("Sem ICF"), None);
        assert_eq!(icf_grade_to_ordinal(""), None);
        assert_eq!(icf_grade_to_ordinal("n.d."), None);
        assert_eq!(icf_grade_to_ordinal("98,5"), None);

        assert_eq!(icf_sem_nota_flag("Aicf"), Some(0.0));
        assert_eq!(icf_sem_nota_flag("E"), Some(0.0));
        assert_eq!(icf_sem_nota_flag("Sem ICF"), Some(1.0));
        assert_eq!(icf_sem_nota_flag(""), None);
        assert_eq!(icf_sem_nota_flag("n.d."), None);
        assert_eq!(icf_sem_nota_flag("98,5"), None);

        // Testa tanto coluna real 2026 ("Ranking da CCONF" com "Bicf"/"Sem ICF") quanto coluna explícita "ICF"
        let xlsx_rows = vec![
            vec![
                String::from("Código Município Completo"),
                String::from("Ranking da CCONF"),
                String::from("CAPAG"),
            ],
            vec![
                String::from("2611606"),
                String::from("Aicf"),
                String::from("A"),
            ],
            vec![
                String::from("2609600"),
                String::from("Sem ICF"),
                String::from("C"),
            ],
            vec![
                String::from("2607901"),
                String::from("n.d."),
                String::from("B"),
            ],
        ];
        let mun_recs = parse_capag_municipios_rows(&xlsx_rows);
        assert_eq!(mun_recs.len(), 3);
        assert_eq!(mun_recs[0].icf_grade, Some(5.0));
        assert_eq!(mun_recs[0].icf_sem_nota_flag, Some(0.0));
        assert_eq!(mun_recs[1].icf_grade, None);
        assert_eq!(mun_recs[1].icf_sem_nota_flag, Some(1.0));
        assert_eq!(mun_recs[2].icf_grade, None);
        assert_eq!(mun_recs[2].icf_sem_nota_flag, None);

        // Coluna explícita ICF sobrepõe-se ao score numérico em Ranking da CCONF
        let xlsx_explicit = vec![
            vec![
                String::from("Código Município Completo"),
                String::from("Ranking da CCONF"),
                String::from("ICF"),
                String::from("CAPAG"),
            ],
            vec![
                String::from("3550308"),
                String::from("96,2"),
                String::from("E"),
                String::from("B"),
            ],
        ];
        let sp_recs = parse_capag_municipios_rows(&xlsx_explicit);
        assert_eq!(sp_recs[0].ranking_cconf, Some(96.2));
        assert_eq!(sp_recs[0].icf_grade, Some(1.0));
        assert_eq!(sp_recs[0].icf_sem_nota_flag, Some(0.0));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                        ('br-pe-jaboatao', 'br-pe', 'municipality', 'Jaboatão', '2607901', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        persist_capag_records_with_datalake_db(
            &db,
            &mun_recs,
            &[],
            &[],
            "sha-icf-test",
            CAPAG_MUN_FALLBACK_URL,
        )
        .expect("persist icf");

        let recife_icf = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_icf_grade_ordinal'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(recife_icf.get_i64(0).unwrap(), 50_000);
        assert_eq!(recife_icf.get_string(1).unwrap(), "nota_ordinal_1_5");

        let recife_sem = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_icf_sem_nota_flag'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_sem, 0);

        let olinda_sem = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_icf_sem_nota_flag'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(olinda_sem, 10_000);

        let olinda_grade_cnt: i64 = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_icf_grade_ordinal'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(olinda_grade_cnt, 0);
    }
}
