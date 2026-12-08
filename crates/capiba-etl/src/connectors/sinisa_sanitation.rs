//! SINISA 2023 sanitation connector (water, sewage, municipal management — GET only, never HEAD).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{normalize_header_key, parse_br_float};
use crate::common::hash::hash_multiple_files;
use crate::common::http::source_cache_dir;
use crate::common::xlsx::{read_xlsx_named_sheets_from_bytes, read_xlsx_named_sheets_from_path};
use crate::common::zip::{find_zip_entry, open_zip_file, read_zip_entry_bytes};
use crate::connectors::axis_c_common::{
    INDICATOR_UPSERT_SQL, load_mun_maps, parse_ibge7_cell, resolve_cached_or_download,
};

pub const SINISA_RESULTADOS_ZIP_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/arquivos/SINISA_Resultados_Ref2023.zip";
pub const SINISA_RESULTADOS_ZIP_FALLBACK_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_Resultados_Ref2023.zip";
pub const SINISA_ESGOTO_ZIP_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_ESGOTO_Planilhas_2023_v2.zip";
pub const SINISA_GESTAO_XLSX_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_GESTAOMUNICIPAL_Informacoes_2023.xlsx";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinisaSyncReport {
    pub status: String,
    pub files_loaded: Vec<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SinisaPoint {
    pub ibge7: String,
    pub metric_key: &'static str,
    pub value: f64,
    pub unit: &'static str,
    pub source_url: &'static str,
}

fn parse_sinisa_numeric(raw: &str) -> Option<f64> {
    let t = raw.trim();
    let norm = normalize_pt_ascii(t);
    if t.is_empty()
        || t == "-"
        || norm == "null"
        || norm.starts_with("nao calc")
        || norm.contains("nao se aplica")
    {
        return None;
    }
    parse_br_float(t).filter(|v| *v >= 0.0)
}

fn parse_sinisa_bool(raw: &str) -> Option<f64> {
    let norm = normalize_pt_ascii(raw);
    if norm.is_empty() || norm == "-" || norm == "null" {
        return None;
    }
    if norm == "sim" || norm.starts_with("sim ") {
        Some(1.0)
    } else if norm == "nao" || norm.starts_with("nao ") {
        Some(0.0)
    } else {
        None
    }
}

fn normalize_sinisa_col_key(raw: &str) -> String {
    normalize_header_key(&raw.replace('*', ""))
}

pub(crate) fn parse_sinisa_numeric_sheet(
    rows: &[Vec<String>],
    var_specs: &[(&str, &'static str, &'static str)],
    source_url: &'static str,
) -> Vec<SinisaPoint> {
    let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (normalize_sinisa_col_key(v), c))
            .collect();
        let has_ibge = map.contains_key("cod_ibge") || map.contains_key("codigo_do_ibge");
        let has_any_var = var_specs.iter().any(|(k, _, _)| map.contains_key(*k));
        (has_ibge && has_any_var).then_some((idx, map))
    }) else {
        return Vec::new();
    };

    let i_ibge = headers
        .get("cod_ibge")
        .or_else(|| headers.get("codigo_do_ibge"))
        .copied()
        .unwrap_or(0);
    let cols: Vec<(usize, &'static str, &'static str)> = var_specs
        .iter()
        .filter_map(|&(col_k, mkey, unit)| headers.get(col_k).map(|&idx| (idx, mkey, unit)))
        .collect();

    let mut out = Vec::new();
    for row in rows.iter().skip(hdr_idx + 1) {
        let Some(ibge7) = row.get(i_ibge).and_then(|s| parse_ibge7_cell(s)) else {
            continue;
        };
        for &(col_idx, metric_key, unit) in &cols {
            if let Some(raw) = row.get(col_idx)
                && let Some(val) = parse_sinisa_numeric(raw)
            {
                out.push(SinisaPoint {
                    ibge7: ibge7.clone(),
                    metric_key,
                    value: val,
                    unit,
                    source_url,
                });
            }
        }
    }
    out
}

pub(crate) fn parse_sinisa_gestao_sheet(
    rows: &[Vec<String>],
    var_specs: &[(&str, &'static str)],
    source_url: &'static str,
) -> Vec<SinisaPoint> {
    let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (normalize_sinisa_col_key(v), c))
            .collect();
        let has_ibge = map.contains_key("cod_ibge") || map.contains_key("codigo_do_ibge");
        let has_any_var = var_specs.iter().any(|(k, _)| map.contains_key(*k));
        (has_ibge && has_any_var).then_some((idx, map))
    }) else {
        return Vec::new();
    };

    let i_ibge = headers
        .get("cod_ibge")
        .or_else(|| headers.get("codigo_do_ibge"))
        .copied()
        .unwrap_or(0);
    let cols: Vec<(usize, &'static str)> = var_specs
        .iter()
        .filter_map(|&(col_k, mkey)| headers.get(col_k).map(|&idx| (idx, mkey)))
        .collect();

    let mut out = Vec::new();
    for row in rows.iter().skip(hdr_idx + 1) {
        let Some(ibge7) = row.get(i_ibge).and_then(|s| parse_ibge7_cell(s)) else {
            continue;
        };
        for &(col_idx, metric_key) in &cols {
            if let Some(raw) = row.get(col_idx)
                && let Some(val) = parse_sinisa_bool(raw)
            {
                out.push(SinisaPoint {
                    ibge7: ibge7.clone(),
                    metric_key,
                    value: val,
                    unit: "indicador_0_1",
                    source_url,
                });
            }
        }
    }
    out
}

fn read_inner_xlsx_from_zip(
    zip_path: &Path,
    filename_needle: &str,
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    let mut outer = open_zip_file(zip_path, "SINISA")?;
    let needle_low = filename_needle.to_ascii_lowercase();
    let Some(target) = find_zip_entry(&mut outer, |name| {
        let low = name.to_ascii_lowercase();
        low.contains(&needle_low) && low.ends_with(".xlsx")
    }) else {
        return Ok(BTreeMap::new());
    };
    let bytes = read_zip_entry_bytes(&mut outer, &target)?;
    read_xlsx_named_sheets_from_bytes(&bytes, wanted_sheets)
}

pub(crate) fn persist_sinisa_points_db(
    db: &CivicSqlDb,
    points: &[SinisaPoint],
    payload_sha256: &str,
    uf_filter: Option<&str>,
    is_truncated: bool,
) -> StoreResult<(usize, usize)> {
    let (mun_by_ibge, _) = load_mun_maps(db, uf_filter)?;
    let now = utc_now_iso();
    let src_name = "Ministério das Cidades — SINISA 2023 (Água, Esgoto e Gestão Municipal)";

    let mut dedup: BTreeMap<(String, &'static str), &SinisaPoint> = BTreeMap::new();
    for pt in points {
        if let Some(tid) = mun_by_ibge.get(&pt.ibge7) {
            dedup.insert((tid.clone(), pt.metric_key), pt);
        }
    }

    let mut counts_by_tid: BTreeMap<String, i64> = BTreeMap::new();
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for ((tid, _), pt) in &dedup {
            let Some(scaled) = checked_scale_metric_x10000(pt.value) else {
                continue;
            };
            tx.execute(
                INDICATOR_UPSERT_SQL,
                &[
                    SqlParam::from(tid),
                    SqlParam::from(pt.metric_key),
                    SqlParam::Int(scaled),
                    SqlParam::from(pt.unit),
                    SqlParam::Int(2023),
                    SqlParam::from(src_name),
                    SqlParam::from(pt.source_url),
                    SqlParam::Int(0),
                    SqlParam::from("2023"),
                    SqlParam::from(&now),
                ],
            )?;
            indicators_upserted += 1;
            *counts_by_tid.entry(tid.clone()).or_insert(0) += 1;
        }

        let meta = ProvenanceMeta {
            source_total_records: None,
            is_truncated,
            reference_period: Some("2023"),
            is_provisional: false,
            budget_basis: None,
        };
        for (tid, cnt) in &counts_by_tid {
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "sinisa_saneamento_2023",
                "Ministério das Cidades — SINISA 2023",
                "ingested",
                Some(2023),
                *cnt,
                Some(SINISA_RESULTADOS_ZIP_URL),
                Some(payload_sha256),
                &format!("{cnt} indicadores SINISA 2023 de água/esgoto/gestão municipal ingeridos."),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((counts_by_tid.len(), indicators_upserted))
}

/// Synchronizes SINISA 2023 using exclusively `GET` requests (never `HEAD`).
pub async fn sync_sinisa_2023_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<SinisaSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "sinisa");
    let p_res = cache_dir.join("SINISA_Resultados_Ref2023.zip");
    let p_esg = cache_dir.join("SINISA_ESGOTO_Planilhas_2023_v2.zip");
    let p_gm = cache_dir.join("SINISA_GESTAOMUNICIPAL_Informacoes_2023.xlsx");

    let mut used_files = Vec::new();
    let mut files_loaded = Vec::new();
    let mut all_points = Vec::new();
    let mut sheets_read = 0_usize;
    let expected_sheets = 8_usize;

    if let Ok(Some((path, _))) = resolve_cached_or_download(
        &p_res,
        &[SINISA_RESULTADOS_ZIP_URL, SINISA_RESULTADOS_ZIP_FALLBACK_URL],
        online,
        120,
        true,
    )
    .await
    {
        let sheets = read_inner_xlsx_from_zip(
            &path,
            "SINISA_AGUA_Indicadores_Base Municipal_2023.xlsx",
            &["Atendimento", "Estruturais e Operacionais", "Qualidade"],
        )?;
        if let Some(rows) = sheets.get("Atendimento") {
            sheets_read += 1;
            all_points.extend(parse_sinisa_numeric_sheet(
                rows,
                &[
                    ("iag0001", "sinisa_agua_atendimento_pop_pct", "%"),
                    ("iag0002", "sinisa_agua_atendimento_urbano_pct", "%"),
                    ("iag0003", "sinisa_agua_atendimento_rural_pct", "%"),
                    ("iag0004", "sinisa_agua_atendimento_domicilios_pct", "%"),
                ],
                SINISA_RESULTADOS_ZIP_URL,
            ));
        }
        for op_sheet in ["Estruturais e Operacionais", "Qualidade"] {
            if let Some(rows) = sheets.get(op_sheet) {
                sheets_read += 1;
                all_points.extend(parse_sinisa_numeric_sheet(
                    rows,
                    &[
                        ("iag1003", "sinisa_agua_hidrometracao_pct", "%"),
                        ("iag2013", "sinisa_agua_perdas_distribuicao_pct", "%"),
                        ("iag2014", "sinisa_agua_perdas_lineares_m3_km_dia", "m3/km/dia"),
                        (
                            "iag3001",
                            "sinisa_agua_intermitencia_paralisacoes_economias",
                            "economias/paralisacao",
                        ),
                        (
                            "iag3002",
                            "sinisa_agua_intermitencia_interrupcoes_economias",
                            "economias/interrupcao",
                        ),
                    ],
                    SINISA_RESULTADOS_ZIP_URL,
                ));
            }
        }
        files_loaded.push(String::from("SINISA_Resultados_Ref2023.zip"));
        used_files.push(path);
    }

    if let Ok(Some((path, _))) =
        resolve_cached_or_download(&p_esg, &[SINISA_ESGOTO_ZIP_URL], online, 120, true).await
    {
        let sheets = read_inner_xlsx_from_zip(
            &path,
            "SINISA_ESGOTO_Indicadores_Base Municipal_2023",
            &["Atendimento", "Estruturais e Operacionais", "Qualidade"],
        )?;
        if let Some(rows) = sheets.get("Atendimento") {
            sheets_read += 1;
            all_points.extend(parse_sinisa_numeric_sheet(
                rows,
                &[
                    ("ies0001", "sinisa_esgoto_atendimento_pop_pct", "%"),
                    ("ies0002", "sinisa_esgoto_atendimento_urbano_pct", "%"),
                    ("ies0004", "sinisa_esgoto_atendimento_domicilios_pct", "%"),
                ],
                SINISA_ESGOTO_ZIP_URL,
            ));
        }
        for op_sheet in ["Estruturais e Operacionais", "Qualidade"] {
            if let Some(rows) = sheets.get(op_sheet) {
                sheets_read += 1;
                all_points.extend(parse_sinisa_numeric_sheet(
                    rows,
                    &[
                        ("ies1007", "sinisa_esgoto_coletado_agua_consumida_pct", "%"),
                        ("ies1008", "sinisa_esgoto_tratado_agua_consumida_pct", "%"),
                        ("ies1009", "sinisa_esgoto_tratado_coletado_pct", "%"),
                    ],
                    SINISA_ESGOTO_ZIP_URL,
                ));
            }
        }
        files_loaded.push(String::from("SINISA_ESGOTO_Planilhas_2023_v2.zip"));
        used_files.push(path);
    }

    if let Ok(Some((path, _))) =
        resolve_cached_or_download(&p_gm, &[SINISA_GESTAO_XLSX_URL], online, 120, true).await
    {
        let sheets = read_xlsx_named_sheets_from_path(
            &path,
            &["GM - Política e Planos", "GM - Controle Social"],
        )?;
        if let Some(rows) = sheets.get("GM - Política e Planos") {
            sheets_read += 1;
            all_points.extend(parse_sinisa_gestao_sheet(
                rows,
                &[
                    ("ogm3001", "sinisa_politica_saneamento_existe"),
                    ("ogm3004", "sinisa_plano_saneamento_existe"),
                ],
                SINISA_GESTAO_XLSX_URL,
            ));
        }
        if let Some(rows) = sheets.get("GM - Controle Social") {
            sheets_read += 1;
            all_points.extend(parse_sinisa_gestao_sheet(
                rows,
                &[
                    ("ogm3201", "sinisa_conselho_saneamento_existe"),
                    ("ogm3204", "sinisa_conselho_afim_saneamento_existe"),
                ],
                SINISA_GESTAO_XLSX_URL,
            ));
        }
        files_loaded.push(String::from("SINISA_GESTAOMUNICIPAL_Informacoes_2023.xlsx"));
        used_files.push(path);
    }

    if used_files.is_empty() || all_points.is_empty() {
        return Ok(SinisaSyncReport {
            status: String::from("source_unavailable"),
            files_loaded,
            municipalities_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::from(
                "Arquivos SINISA 2023 ausentes em data/raw/sinisa/ e indisponíveis via GET.",
            ),
        });
    }

    let payload_sha256 = hash_multiple_files(&used_files)?;
    let is_truncated = sheets_read < expected_sheets;
    let (muns_updated, indicators_upserted) =
        persist_sinisa_points_db(db, &all_points, &payload_sha256, uf_filter, is_truncated)?;

    Ok(SinisaSyncReport {
        status: String::from("ingested"),
        files_loaded,
        municipalities_updated: muns_updated,
        indicators_upserted,
        payload_sha256: Some(payload_sha256),
        detail: format!(
            "SINISA 2023 ingerido: {indicators_upserted} indicadores em {muns_updated} municípios."
        ),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::io::{Cursor, Write};

    use capiba_store::db::{init_schema, open_connection};
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_sinisa_xlsx(sheets: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();

            let mut wb_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#,
            );
            let mut rels_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
            );
            for (idx, (name, body)) in sheets.iter().enumerate() {
                let n = idx + 1;
                wb_xml.push_str(&format!(r#"<sheet name="{name}" sheetId="{n}" r:id="rId{n}"/>"#));
                rels_xml.push_str(&format!(
                    r#"<Relationship Id="rId{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{n}.xml"/>"#
                ));
                zw.start_file(format!("xl/worksheets/sheet{n}.xml"), opts)
                    .unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            wb_xml.push_str("</sheets></workbook>");
            rels_xml.push_str("</Relationships>");

            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb_xml.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels_xml.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn parses_sinisa_headers_operational_metrics_and_flags_truncation() {
        let sinisa_bytes = build_sinisa_xlsx(&[(
            "Atendimento",
            r#"<worksheet><sheetData>
                <row r="1"><c r="A1" t="inlineStr"><is><t>SINISA</t></is></c></row>
                <row r="2"><c r="A2" t="inlineStr"><is><t>cod_IBGE</t></is></c><c r="B2" t="inlineStr"><is><t>IAG0001</t></is></c><c r="C2" t="inlineStr"><is><t>IAG0002</t></is></c></row>
                <row r="3"><c r="A3"><v>2611606</v></c><c r="B3"><v>94.5</v></c><c r="C3" t="inlineStr"><is><t>Não Calc.- Div/0</t></is></c></row>
            </sheetData></worksheet>"#,
        )]);
        let s_sheets = read_xlsx_named_sheets_from_bytes(&sinisa_bytes, &["Atendimento"]).expect("sinisa");
        let s_pts = parse_sinisa_numeric_sheet(
            s_sheets.get("Atendimento").unwrap(),
            &[
                ("iag0001", "sinisa_agua_atendimento_pop_pct", "%"),
                ("iag0002", "sinisa_agua_atendimento_urbano_pct", "%"),
            ],
            SINISA_RESULTADOS_ZIP_URL,
        );
        assert_eq!(s_pts.len(), 1);
        assert_eq!(s_pts[0].metric_key, "sinisa_agua_atendimento_pop_pct");
        assert!((s_pts[0].value - 94.5).abs() < 1e-6);

        let sinisa_op_bytes = build_sinisa_xlsx(&[(
            "Estruturais e Operacionais",
            r#"<worksheet><sheetData>
                <row r="1"><c r="A1" t="inlineStr"><is><t>cod_IBGE</t></is></c><c r="B1" t="inlineStr"><is><t>IAG2013</t></is></c><c r="C1" t="inlineStr"><is><t>IAG3001</t></is></c><c r="D1" t="inlineStr"><is><t>IES1008</t></is></c><c r="E1" t="inlineStr"><is><t>IES1009</t></is></c></row>
                <row r="2"><c r="A2"><v>2611606</v></c><c r="B2"><v>42.5</v></c><c r="C2"><v>150</v></c><c r="D2"><v>55.2</v></c><c r="E2"><v>88.4</v></c></row>
            </sheetData></worksheet>"#,
        )]);
        let s_op = read_xlsx_named_sheets_from_bytes(&sinisa_op_bytes, &["Estruturais e Operacionais"]).expect("sinisa op");
        let pts = parse_sinisa_numeric_sheet(
            s_op.get("Estruturais e Operacionais").unwrap(),
            &[
                ("iag2013", "sinisa_agua_perdas_distribuicao_pct", "%"),
                ("iag3001", "sinisa_agua_intermitencia_paralisacoes_economias", "economias/paralisacao"),
                ("ies1008", "sinisa_esgoto_tratado_agua_consumida_pct", "%"),
                ("ies1009", "sinisa_esgoto_tratado_coletado_pct", "%"),
            ],
            SINISA_RESULTADOS_ZIP_URL,
        );
        assert_eq!(pts.len(), 4);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        let sinisa_pts = vec![SinisaPoint {
            ibge7: String::from("2611606"),
            metric_key: "sinisa_agua_atendimento_pop_pct",
            value: 95.0,
            unit: "%",
            source_url: SINISA_RESULTADOS_ZIP_URL,
        }];
        persist_sinisa_points_db(&db, &sinisa_pts, "sha-sinisa-trunc", None, true).expect("sinisa trunc");
        let sinisa_trunc = db
            .query_opt(
                "SELECT is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'sinisa_saneamento_2023'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(sinisa_trunc, 1);
    }
}
