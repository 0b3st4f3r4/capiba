//! Conectores Oficiais de Capacidade Institucional, Desastres, Saneamento, Cultura e Segurança (Eixo C):
//! - IBGE MUNIC 2023 + 2024 (`Base_MUNIC_2024_20251107.xlsx` e `Base_MUNIC_2023.xlsx`)
//! - Atlas Digital S2iD (`BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv`)
//! - SINISA 2023 (`SINISA_Resultados_Ref2023.zip`, `SINISA_ESGOTO_Planilhas_2023_v2.zip`, `SINISA_GESTAOMUNICIPAL_Informacoes_2023.xlsx` — exclusivamente via GET)
//! - SALIC API (`https://api.salic.cultura.gov.br/api/v1/projetos` — agregação Zero-PII)
//! - ISP-RJ (`https://www.ispdados.rj.gov.br/Arquivos/BaseMunicipioMensal.csv`)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Seek};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use chrono::{Datelike, NaiveDate, Utc};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{
    decode_cp1252_line, decode_html_entities, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_br_float, parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, percent_encode_query, source_cache_dir,
    stream_download_to_cache,
};
use crate::common::checked_scale_metric_x10000;

pub const IBGE_MUNIC_2024_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2024/Base_de_Dados/Base_MUNIC_2024_20251107.xlsx";
pub const IBGE_MUNIC_2023_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2023/Base_de_Dados/Base_MUNIC_2023.xlsx";

pub const S2ID_ATLAS_CSV_URL: &str =
    "https://atlasdigital.mdr.gov.br/arquivos/2026/BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv";

pub const SINISA_RESULTADOS_ZIP_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/arquivos/SINISA_Resultados_Ref2023.zip";
pub const SINISA_RESULTADOS_ZIP_FALLBACK_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_Resultados_Ref2023.zip";
pub const SINISA_ESGOTO_ZIP_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_ESGOTO_Planilhas_2023_v2.zip";
pub const SINISA_GESTAO_XLSX_URL: &str =
    "https://www.gov.br/cidades/pt-br/acesso-a-informacao/acoes-e-programas/saneamento/sinisa/resultados-sinisa/SINISA_GESTAOMUNICIPAL_Informacoes_2023.xlsx";

pub const SALIC_PROJETOS_URL: &str = "https://api.salic.cultura.gov.br/api/v1/projetos";
pub const ISP_RJ_CSV_URL: &str =
    "https://www.ispdados.rj.gov.br/Arquivos/BaseMunicipioMensal.csv";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MunicSyncReport {
    pub status: String,
    pub sheets_read: Vec<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S2idSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub rows_read: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub max_year: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinisaSyncReport {
    pub status: String,
    pub files_loaded: Vec<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalicSyncReport {
    pub status: String,
    pub source_url: String,
    pub payload_sha256: Option<String>,
    pub projects_fetched: usize,
    pub source_total_records: Option<i64>,
    pub is_truncated: bool,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspRjSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub rows_read: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    pub detail: String,
}

// ============================================================================
// Leitor puro-Rust multi-aba de XLSX (`zip`, Zero deps externas)
// ============================================================================

fn extract_xml_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let pat = format!("{name}={quote}");
        let mut search_from = 0;
        while let Some(rel) = attrs[search_from..].find(&pat) {
            let idx = search_from + rel;
            let boundary_ok = idx == 0
                || attrs.as_bytes()[idx - 1].is_ascii_whitespace()
                || attrs.as_bytes()[idx - 1] == b':';
            if boundary_ok {
                let rest = &attrs[idx + pat.len()..];
                if let Some(end) = rest.find(quote) {
                    return Some(&rest[..end]);
                }
            }
            search_from = idx + pat.len();
        }
    }
    None
}

fn col_ref_to_index(cell_ref: &str) -> Option<usize> {
    let mut col: usize = 0;
    let mut saw_alpha = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
            col = col * 26 + usize::from(b.to_ascii_uppercase() - b'A') + 1;
        } else {
            break;
        }
    }
    saw_alpha.then(|| col.saturating_sub(1))
}

fn extract_all_t_segments(xml_slice: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    while let Some(rel) = xml_slice[pos..].find("<t") {
        let tag_start = pos + rel;
        let after_t = &xml_slice[tag_start + 2..];
        if !after_t
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            pos = tag_start + 2;
            continue;
        }
        let Some(gt_rel) = xml_slice[tag_start..].find('>') else {
            break;
        };
        if xml_slice[tag_start..tag_start + gt_rel + 1].ends_with("/>") {
            pos = tag_start + gt_rel + 1;
            continue;
        }
        let text_start = tag_start + gt_rel + 1;
        let Some(close_rel) = xml_slice[text_start..].find("</t>") else {
            break;
        };
        out.push_str(&decode_html_entities(
            &xml_slice[text_start..text_start + close_rel],
        ));
        pos = text_start + close_rel + 4;
    }
    out
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("<si") {
        let start = pos + rel;
        let after = &xml[start + 3..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            pos = start + 3;
            continue;
        }
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let body_start = start + gt_rel + 1;
        let Some(end_rel) = xml[body_start..].find("</si>") else {
            break;
        };
        strings.push(extract_all_t_segments(&xml[body_start..body_start + end_rel]));
        pos = body_start + end_rel + 5;
    }
    strings
}

fn extract_first_v(cell_body: &str) -> Option<String> {
    let start_rel = cell_body.find("<v")?;
    let gt_rel = cell_body[start_rel..].find('>')?;
    let val_start = start_rel + gt_rel + 1;
    let end_rel = cell_body[val_start..].find("</v>")?;
    Some(decode_html_entities(&cell_body[val_start..val_start + end_rel]))
}

fn parse_worksheet_rows(sheet_xml: &str, shared_strings: &[String]) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut rpos = 0;
    while let Some(r_rel) = sheet_xml[rpos..].find("<row") {
        let row_start = rpos + r_rel;
        let after = &sheet_xml[row_start + 4..];
        if !after
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
        {
            rpos = row_start + 4;
            continue;
        }
        let Some(gt_rel) = sheet_xml[row_start..].find('>') else {
            break;
        };
        if sheet_xml[row_start..row_start + gt_rel + 1].ends_with("/>") {
            rpos = row_start + gt_rel + 1;
            continue;
        }
        let body_start = row_start + gt_rel + 1;
        let Some(end_rel) = sheet_xml[body_start..].find("</row>") else {
            break;
        };
        let row_body = &sheet_xml[body_start..body_start + end_rel];
        rpos = body_start + end_rel + 6;

        let mut row_cells: Vec<String> = Vec::new();
        let mut cpos = 0;
        let mut fallback_col = 0_usize;
        while let Some(c_rel) = row_body[cpos..].find("<c") {
            let c_start = cpos + c_rel;
            let c_after = &row_body[c_start + 2..];
            if !c_after
                .chars()
                .next()
                .is_some_and(|ch| ch == '>' || ch.is_ascii_whitespace())
            {
                cpos = c_start + 2;
                continue;
            }
            let Some(c_gt_rel) = row_body[c_start..].find('>') else {
                break;
            };
            let open_tag = &row_body[c_start..c_start + c_gt_rel + 1];
            let c_type = extract_xml_attr(open_tag, "t").unwrap_or("");
            let col_idx = extract_xml_attr(open_tag, "r")
                .and_then(col_ref_to_index)
                .unwrap_or(fallback_col);
            fallback_col = col_idx + 1;

            if open_tag.ends_with("/>") {
                cpos = c_start + c_gt_rel + 1;
                continue;
            }
            let c_body_start = c_start + c_gt_rel + 1;
            let Some(c_end_rel) = row_body[c_body_start..].find("</c>") else {
                break;
            };
            let cell_body = &row_body[c_body_start..c_body_start + c_end_rel];
            cpos = c_body_start + c_end_rel + 4;

            let value = match c_type {
                "s" => extract_first_v(cell_body)
                    .and_then(|idx_str| idx_str.trim().parse::<usize>().ok())
                    .and_then(|idx| shared_strings.get(idx).cloned())
                    .unwrap_or_default(),
                "inlineStr" => extract_all_t_segments(cell_body),
                _ => extract_first_v(cell_body).unwrap_or_default(),
            };

            if row_cells.len() <= col_idx {
                row_cells.resize(col_idx + 1, String::new());
            }
            row_cells[col_idx] = value.trim().to_owned();
        }

        if row_cells.iter().any(|c| !c.is_empty()) {
            rows.push(row_cells);
        }
    }
    rows
}

fn parse_workbook_sheet_targets<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Vec<(String, String)> {
    let mut rel_targets: HashMap<String, String> = HashMap::new();
    if let Ok(mut rels_file) = archive.by_name("xl/_rels/workbook.xml.rels") {
        let mut rels_xml = String::new();
        if rels_file.read_to_string(&mut rels_xml).is_ok() {
            let mut pos = 0;
            while let Some(rel) = rels_xml[pos..].find("<Relationship") {
                let start = pos + rel;
                let Some(gt) = rels_xml[start..].find('>') else {
                    break;
                };
                let tag = &rels_xml[start..start + gt + 1];
                if let (Some(id), Some(target)) =
                    (extract_xml_attr(tag, "Id"), extract_xml_attr(tag, "Target"))
                {
                    let clean = target.trim_start_matches('/');
                    let full = if clean.starts_with("xl/") {
                        clean.to_owned()
                    } else {
                        format!("xl/{clean}")
                    };
                    rel_targets.insert(id.to_owned(), full);
                }
                pos = start + gt + 1;
            }
        }
    }

    let mut sheets = Vec::new();
    if let Ok(mut wb_file) = archive.by_name("xl/workbook.xml") {
        let mut wb_xml = String::new();
        if wb_file.read_to_string(&mut wb_xml).is_ok() {
            let mut pos = 0;
            while let Some(rel) = wb_xml[pos..].find("<sheet") {
                let start = pos + rel;
                let after = &wb_xml[start + 6..];
                if !after
                    .chars()
                    .next()
                    .is_some_and(|c| c == '>' || c.is_ascii_whitespace())
                {
                    pos = start + 6;
                    continue;
                }
                let Some(gt) = wb_xml[start..].find('>') else {
                    break;
                };
                let tag = &wb_xml[start..start + gt + 1];
                if let Some(raw_name) = extract_xml_attr(tag, "name") {
                    let name = decode_html_entities(raw_name);
                    let rid = extract_xml_attr(tag, "id").or_else(|| extract_xml_attr(tag, "r:id"));
                    if let Some(rid_val) = rid
                        && let Some(path) = rel_targets.get(rid_val)
                    {
                        sheets.push((name, path.clone()));
                    }
                }
                pos = start + gt + 1;
            }
        }
    }
    sheets
}

/// Lê apenas as abas solicitadas de um arquivo `.xlsx` (matching por nome exato ou ASCII normalizado).
pub(crate) fn read_xlsx_named_sheets_from_reader<R: Read + Seek>(
    reader: R,
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| StoreError::BadRequest(format!("Arquivo XLSX/ZIP inválido: {e}")))?;

    let available = parse_workbook_sheet_targets(&mut archive);
    let mut selected: Vec<(String, String)> = Vec::new();
    for &wanted in wanted_sheets {
        let wanted_norm = normalize_pt_ascii(wanted);
        if let Some((_, path)) = available.iter().find(|(n, _)| {
            n.trim().eq_ignore_ascii_case(wanted) || normalize_pt_ascii(n) == wanted_norm
        }) {
            selected.push((wanted.to_owned(), path.clone()));
        }
    }

    if selected.is_empty() {
        return Ok(BTreeMap::new());
    }

    let mut shared_strings = Vec::new();
    if let Ok(mut ss_file) = archive.by_name("xl/sharedStrings.xml") {
        let mut ss_xml = String::new();
        ss_file
            .read_to_string(&mut ss_xml)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler sharedStrings.xml: {e}")))?;
        shared_strings = parse_shared_strings(&ss_xml);
    }

    let mut out = BTreeMap::new();
    for (sheet_key, zip_path) in selected {
        let Ok(mut sheet_file) = archive.by_name(&zip_path) else {
            continue;
        };
        let mut sheet_xml = String::new();
        sheet_file
            .read_to_string(&mut sheet_xml)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler {zip_path}: {e}")))?;
        out.insert(sheet_key, parse_worksheet_rows(&sheet_xml, &shared_strings));
    }
    Ok(out)
}

pub(crate) fn read_xlsx_named_sheets_from_path(
    path: &Path,
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir XLSX '{}': {e}", path.display()))
    })?;
    read_xlsx_named_sheets_from_reader(file, wanted_sheets)
}

pub(crate) fn read_xlsx_named_sheets_from_bytes(
    bytes: &[u8],
    wanted_sheets: &[&str],
) -> StoreResult<BTreeMap<String, Vec<Vec<String>>>> {
    read_xlsx_named_sheets_from_reader(Cursor::new(bytes), wanted_sheets)
}

fn parse_ibge7_cell(raw: &str) -> Option<String> {
    let base = raw.trim().split('.').next().unwrap_or(raw);
    let d = digits_only(base);
    (d.len() == 7).then_some(d)
}

type MunLookupMaps = (HashMap<String, String>, HashMap<(String, String), String>);
type S2idAggMap = BTreeMap<(String, i64), S2idMunYearAgg>;
type IspRjAggMap = BTreeMap<(String, i64), IspRjMunYearAgg>;

fn load_mun_maps(db: &CivicSqlDb, uf_filter: Option<&str>) -> StoreResult<MunLookupMaps> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let uf_parent = norm_uf.as_deref().map(|u| format!("br-{}", u.to_lowercase()));

    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT id, name, ibge_code, parent_id
             FROM territories
             WHERE level = 'municipality' AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, name, ibge_code, parent_id
             FROM territories
             WHERE level = 'municipality'",
            &[],
        )?
    };

    let mut by_ibge = HashMap::with_capacity(rows.len());
    let mut by_name_uf = HashMap::with_capacity(rows.len());
    for r in rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let ibge_opt = r.get_opt_string(2)?;
        let parent_id = r.get_opt_string(3)?.unwrap_or_default();
        if let Some(ibge) = ibge_opt
            && ibge.len() == 7
        {
            by_ibge.insert(ibge, tid.clone());
        }
        let uf = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_ascii_uppercase();
        if uf.len() == 2 {
            by_name_uf.insert((normalize_pt_ascii(&name), uf), tid);
        }
    }
    Ok((by_ibge, by_name_uf))
}

async fn resolve_cached_or_download(
    cache_path: &Path,
    urls: &[&str],
    online: bool,
    timeout_secs: u64,
    validate_zip: bool,
) -> Result<Option<(PathBuf, String)>, String> {
    let cache_ok = if validate_zip {
        is_valid_zip_file(cache_path)
    } else {
        cache_path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
    };
    if cache_ok {
        let sha = sha256_file(cache_path).map_err(|e| e.to_string())?;
        return Ok(Some((cache_path.to_path_buf(), sha)));
    }
    if !online {
        return Ok(None);
    }
    let client = build_http_client(timeout_secs).map_err(|e| e.to_string())?;
    let (_url, sha) = stream_download_to_cache(&client, urls, cache_path).await?;
    Ok(Some((cache_path.to_path_buf(), sha)))
}

// ============================================================================
// 1) IBGE MUNIC 2023 + 2024
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub(crate) struct MunicVarSpec {
    col_key: &'static str,
    metric_key: &'static str,
    is_structure_kind: bool,
}

const MUNIC_2024_SPECS: &[(&str, &[MunicVarSpec])] = &[
    (
        "Governanca",
        &[
            MunicVarSpec { col_key: "mgov01", metric_key: "munic_lei_acesso_informacao", is_structure_kind: false },
            MunicVarSpec { col_key: "mgov09", metric_key: "munic_controle_interno", is_structure_kind: false },
            MunicVarSpec { col_key: "mgov36", metric_key: "munic_lgpd_regulamentacao", is_structure_kind: false },
        ],
    ),
    (
        "Informática e comunicação",
        &[
            MunicVarSpec { col_key: "mtic06", metric_key: "munic_estrutura_tic", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic12a4", metric_key: "munic_diario_oficial_site", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic12b1", metric_key: "munic_ouvidoria_online", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic271", metric_key: "munic_portal_transparencia", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic272", metric_key: "munic_portal_dados_abertos", is_structure_kind: false },
        ],
    ),
    (
        "Transporte e mobilidade urbana",
        &[
            MunicVarSpec { col_key: "mtra01", metric_key: "munic_orgao_transporte", is_structure_kind: true },
            MunicVarSpec { col_key: "mtra07", metric_key: "munic_plano_transporte", is_structure_kind: false },
            MunicVarSpec { col_key: "mtra10", metric_key: "munic_conselho_transporte", is_structure_kind: false },
            MunicVarSpec { col_key: "mtra16", metric_key: "munic_fundo_transporte", is_structure_kind: false },
        ],
    ),
    (
        "Habitacao",
        &[
            MunicVarSpec { col_key: "mhab01", metric_key: "munic_orgao_habitacao", is_structure_kind: true },
            MunicVarSpec { col_key: "mhab07", metric_key: "munic_plano_habitacao", is_structure_kind: false },
            MunicVarSpec { col_key: "mhab10", metric_key: "munic_conselho_habitacao", is_structure_kind: false },
        ],
    ),
];

const MUNIC_2023_SPECS: &[(&str, &[MunicVarSpec])] = &[
    (
        "Direitos Humanos",
        &[
            MunicVarSpec { col_key: "mdhu01", metric_key: "munic_orgao_direitos_humanos", is_structure_kind: true },
            MunicVarSpec { col_key: "mdhu12", metric_key: "munic_conselho_direitos_humanos", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu18", metric_key: "munic_conselho_crianca_adolescente", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu24", metric_key: "munic_conselho_idoso", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu30", metric_key: "munic_conselho_pcd", is_structure_kind: false },
        ],
    ),
    (
        "Primeira Infância",
        &[
            MunicVarSpec { col_key: "mpri01", metric_key: "munic_plano_primeira_infancia", is_structure_kind: false },
            MunicVarSpec { col_key: "mpri02", metric_key: "munic_comite_primeira_infancia", is_structure_kind: false },
            MunicVarSpec { col_key: "mpri05", metric_key: "munic_programa_primeira_infancia", is_structure_kind: false },
        ],
    ),
    (
        "Assistência Social",
        &[
            MunicVarSpec { col_key: "mass01", metric_key: "munic_orgao_assistencia_social", is_structure_kind: true },
            MunicVarSpec { col_key: "mass11", metric_key: "munic_plano_assistencia_social", is_structure_kind: false },
            MunicVarSpec { col_key: "mass16", metric_key: "munic_conselho_assistencia_social", is_structure_kind: false },
            MunicVarSpec { col_key: "mass22", metric_key: "munic_fundo_assistencia_social", is_structure_kind: false },
        ],
    ),
    (
        "Segurança Alimentar",
        &[
            MunicVarSpec { col_key: "msan01", metric_key: "munic_orgao_seguranca_alimentar", is_structure_kind: true },
            MunicVarSpec { col_key: "msan04", metric_key: "munic_lei_seguranca_alimentar", is_structure_kind: false },
            MunicVarSpec { col_key: "msan05", metric_key: "munic_conselho_seguranca_alimentar", is_structure_kind: false },
        ],
    ),
    (
        "Segurança Pública",
        &[
            MunicVarSpec { col_key: "mseg01", metric_key: "munic_orgao_seguranca_publica", is_structure_kind: true },
            MunicVarSpec { col_key: "mseg07", metric_key: "munic_conselho_seguranca_publica", is_structure_kind: false },
        ],
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MunicAnswer {
    Yes,
    InProgress,
    No,
    Missing,
}

fn parse_munic_indicator_value(raw: &str, is_structure_kind: bool) -> MunicAnswer {
    let norm = normalize_pt_ascii(raw);
    if norm.is_empty()
        || norm == "-"
        || norm == "null"
        || norm == "na"
        || norm.contains("recusa")
        || norm.contains("nao informou")
        || norm.contains("nao informado")
        || norm.contains("nao sabe")
        || norm.contains("nao aplicavel")
        || norm.contains("nao se aplica")
        || norm.contains("sem informacao")
        || norm.contains("ignorado")
    {
        return MunicAnswer::Missing;
    }
    if norm.contains("em elaboracao") {
        return MunicAnswer::InProgress;
    }
    if is_structure_kind {
        // Reconhecer negações oficiais ANTES de pontuar estrutura presente
        if norm == "nao"
            || norm.starts_with("nao ")
            || norm.contains("nao possui")
            || norm.contains("inexistente")
            || norm.contains("sem estrutura")
            || norm.contains("sem orgao")
            || norm.starts_with("sem ")
            || norm.contains("nao ha")
            || norm.contains("nenhum")
            || norm.contains("nao existe")
            || norm.contains("nao tem")
            || norm == "0"
        {
            return MunicAnswer::No;
        }
        return MunicAnswer::Yes;
    }
    if norm == "sim" || norm.starts_with("sim ") || norm.starts_with("possui") || norm == "1" {
        MunicAnswer::Yes
    } else if norm == "nao"
        || norm.starts_with("nao ")
        || norm.contains("nao possui")
        || norm.contains("nao disponibiliza")
        || norm.contains("inexistente")
        || norm.contains("nao ha")
        || norm.contains("nenhum")
        || norm.contains("nao existe")
        || norm == "0"
    {
        MunicAnswer::No
    } else {
        MunicAnswer::Missing
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct MunicScoreAcc {
    yes: usize,
    in_progress: usize,
    answered: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct MunicPoint {
    pub ibge7: String,
    pub year: i64,
    pub metric_key: &'static str,
    pub value: f64,
    pub unit: &'static str,
    pub source_url: &'static str,
}

pub(crate) fn parse_munic_sheets(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    specs: &[(&str, &[MunicVarSpec])],
    year: i64,
    source_url: &'static str,
    composite_metric_key: &'static str,
) -> (Vec<MunicPoint>, Vec<String>) {
    let mut points = Vec::new();
    let mut read_sheets = Vec::new();
    let mut score_acc: BTreeMap<String, MunicScoreAcc> = BTreeMap::new();
    let mut total_mapped_vars = 0_usize;

    for &(sheet_name, var_specs) in specs {
        let wanted_norm = normalize_pt_ascii(sheet_name);
        let Some(rows) = sheets.get(sheet_name).or_else(|| {
            sheets
                .iter()
                .find(|(k, _)| {
                    k.trim().eq_ignore_ascii_case(sheet_name)
                        || normalize_pt_ascii(k) == wanted_norm
                })
                .map(|(_, v)| v)
        }) else {
            continue;
        };
        let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
            let map: HashMap<String, usize> = row
                .iter()
                .enumerate()
                .map(|(c, v)| (normalize_header_key(v), c))
                .collect();
            let has_cod = map.contains_key("codmun") || map.contains_key("cod_munic");
            has_cod.then_some((idx, map))
        }) else {
            continue;
        };
        read_sheets.push(format!("{year}:{sheet_name}"));
        let i_cod = headers
            .get("codmun")
            .or_else(|| headers.get("cod_munic"))
            .copied()
            .unwrap_or(0);

        let mapped_vars: Vec<(usize, &MunicVarSpec)> = var_specs
            .iter()
            .filter_map(|vs| headers.get(vs.col_key).map(|&col| (col, vs)))
            .collect();
        total_mapped_vars += mapped_vars.len();

        for row in rows.iter().skip(hdr_idx + 1) {
            let Some(ibge7) = row.get(i_cod).and_then(|s| parse_ibge7_cell(s)) else {
                continue;
            };
            for &(col_idx, vs) in &mapped_vars {
                let Some(raw) = row.get(col_idx) else {
                    continue;
                };
                match parse_munic_indicator_value(raw, vs.is_structure_kind) {
                    MunicAnswer::Yes => {
                        points.push(MunicPoint {
                            ibge7: ibge7.clone(),
                            year,
                            metric_key: vs.metric_key,
                            value: 1.0,
                            unit: "indicador_0_1",
                            source_url,
                        });
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.yes += 1;
                        entry.answered += 1;
                    }
                    MunicAnswer::No => {
                        points.push(MunicPoint {
                            ibge7: ibge7.clone(),
                            year,
                            metric_key: vs.metric_key,
                            value: 0.0,
                            unit: "indicador_0_1",
                            source_url,
                        });
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.answered += 1;
                    }
                    MunicAnswer::InProgress => {
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.in_progress += 1;
                        entry.answered += 1;
                    }
                    MunicAnswer::Missing => {}
                }
            }
        }
    }

    for (ibge7, acc) in score_acc {
        if acc.answered > 0 {
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_atendidos",
                value: acc.yes as f64,
                unit: "itens",
                source_url,
            });
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_em_elaboracao",
                value: acc.in_progress as f64,
                unit: "itens",
                source_url,
            });
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_respondidos",
                value: acc.answered as f64,
                unit: "itens",
                source_url,
            });
            if acc.answered >= 5 && acc.answered * 2 >= total_mapped_vars {
                points.push(MunicPoint {
                    ibge7,
                    year,
                    metric_key: composite_metric_key,
                    value: (acc.yes as f64 / acc.answered as f64) * 100.0,
                    unit: "%",
                    source_url,
                });
            }
        }
    }

    (points, read_sheets)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MunicCouncilQualitySpec {
    sheet_name: &'static str,
    delib_col_key: Option<&'static str>,
    meetings_col_key: Option<&'static str>,
}

const MUNIC_2024_COUNCIL_QUALITY_SPECS: &[MunicCouncilQualitySpec] = &[
    MunicCouncilQualitySpec {
        sheet_name: "Governanca",
        delib_col_key: Some("mgov272"),
        meetings_col_key: Some("mgov28"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Habitacao",
        delib_col_key: Some("mhab112"),
        meetings_col_key: Some("mhab12"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Transporte e mobilidade urbana",
        delib_col_key: Some("mtra112"),
        meetings_col_key: Some("mtra12"),
    },
];

const MUNIC_2023_COUNCIL_QUALITY_SPECS: &[MunicCouncilQualitySpec] = &[
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu132"),
        meetings_col_key: Some("mdhu14"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu192"),
        meetings_col_key: Some("mdhu20"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu252"),
        meetings_col_key: Some("mdhu26"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu312"),
        meetings_col_key: Some("mdhu32"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu372"),
        meetings_col_key: Some("mdhu38"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu432"),
        meetings_col_key: Some("mdhu44"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu492"),
        meetings_col_key: Some("mdhu50"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Segurança Alimentar",
        delib_col_key: Some("msan062"),
        meetings_col_key: Some("msan07"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Segurança Pública",
        delib_col_key: Some("mseg082"),
        meetings_col_key: Some("mseg09"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Assistência Social",
        delib_col_key: None,
        meetings_col_key: Some("mass17"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Primeira Infância",
        delib_col_key: None,
        meetings_col_key: Some("mpri04"),
    },
];

fn parse_munic_council_meetings(raw: &str) -> Option<usize> {
    let t = raw.trim();
    if t.is_empty() || t == "-" {
        return None;
    }
    if let Some(dot) = t.find('.') {
        let head = &t[..dot];
        let tail = &t[dot + 1..];
        if (1..=2).contains(&tail.len())
            && tail.bytes().all(|b| b == b'0')
            && let Ok(n) = head.parse::<usize>()
        {
            return (n <= 3660).then_some(n);
        }
    }
    let cleaned = t.replace('.', "");
    if let Ok(n) = cleaned.parse::<usize>() {
        return (n <= 3660).then_some(n);
    }
    None
}

#[derive(Debug, Default, Clone, Copy)]
struct MunicCouncilQualityAcc {
    observed: bool,
    deliberativos: usize,
    ativos_12m: usize,
    reunioes_12m: usize,
}

pub(crate) fn parse_munic_council_quality(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    specs: &[MunicCouncilQualitySpec],
    year: i64,
    source_url: &'static str,
) -> Vec<MunicPoint> {
    let mut by_sheet: BTreeMap<&str, Vec<&MunicCouncilQualitySpec>> = BTreeMap::new();
    for spec in specs {
        by_sheet.entry(spec.sheet_name).or_default().push(spec);
    }

    let mut by_ibge: BTreeMap<String, MunicCouncilQualityAcc> = BTreeMap::new();
    for (sheet_name, sheet_specs) in by_sheet {
        let wanted_norm = normalize_pt_ascii(sheet_name);
        let Some(rows) = sheets.get(sheet_name).or_else(|| {
            sheets
                .iter()
                .find(|(k, _)| {
                    k.trim().eq_ignore_ascii_case(sheet_name)
                        || normalize_pt_ascii(k) == wanted_norm
                })
                .map(|(_, v)| v)
        }) else {
            continue;
        };
        let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
            let map: HashMap<String, usize> = row
                .iter()
                .enumerate()
                .map(|(c, v)| (normalize_header_key(v), c))
                .collect();
            let has_cod = map.contains_key("codmun") || map.contains_key("cod_munic");
            has_cod.then_some((idx, map))
        }) else {
            continue;
        };
        let i_cod = headers
            .get("codmun")
            .or_else(|| headers.get("cod_munic"))
            .copied()
            .unwrap_or(0);

        let col_pairs: Vec<(Option<usize>, Option<usize>)> = sheet_specs
            .iter()
            .map(|sp| {
                (
                    sp.delib_col_key.and_then(|k| headers.get(k).copied()),
                    sp.meetings_col_key.and_then(|k| headers.get(k).copied()),
                )
            })
            .collect();

        for row in rows.iter().skip(hdr_idx + 1) {
            let Some(ibge7) = row.get(i_cod).and_then(|s| parse_ibge7_cell(s)) else {
                continue;
            };
            for &(d_col, m_col) in &col_pairs {
                if let Some(dc) = d_col
                    && let Some(raw) = row.get(dc)
                {
                    match parse_munic_indicator_value(raw, false) {
                        MunicAnswer::Yes => {
                            let e = by_ibge.entry(ibge7.clone()).or_default();
                            e.observed = true;
                            e.deliberativos += 1;
                        }
                        MunicAnswer::No => {
                            let e = by_ibge.entry(ibge7.clone()).or_default();
                            e.observed = true;
                        }
                        MunicAnswer::InProgress | MunicAnswer::Missing => {}
                    }
                }
                if let Some(mc) = m_col
                    && let Some(raw) = row.get(mc)
                    && let Some(cnt) = parse_munic_council_meetings(raw)
                {
                    let e = by_ibge.entry(ibge7.clone()).or_default();
                    e.observed = true;
                    if cnt >= 1 {
                        e.ativos_12m += 1;
                    }
                    e.reunioes_12m = e.reunioes_12m.saturating_add(cnt);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(by_ibge.len() * 3);
    for (ibge7, acc) in by_ibge {
        if !acc.observed {
            continue;
        }
        out.push(MunicPoint {
            ibge7: ibge7.clone(),
            year,
            metric_key: "munic_conselhos_deliberativos_count",
            value: acc.deliberativos as f64,
            unit: "conselhos",
            source_url,
        });
        out.push(MunicPoint {
            ibge7: ibge7.clone(),
            year,
            metric_key: "munic_conselhos_ativos_12m_count",
            value: acc.ativos_12m as f64,
            unit: "conselhos",
            source_url,
        });
        out.push(MunicPoint {
            ibge7,
            year,
            metric_key: "munic_conselhos_reunioes_12m_total",
            value: acc.reunioes_12m as f64,
            unit: "reunioes",
            source_url,
        });
    }
    out
}

pub(crate) fn parse_munic_recursos_humanos(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    year: i64,
    source_url: &'static str,
) -> Vec<MunicPoint> {
    let Some(rows) = sheets
        .get("Recursos humanos")
        .or_else(|| {
            sheets
                .iter()
                .find(|(k, _)| normalize_pt_ascii(k) == "recursos humanos")
                .map(|(_, v)| v)
        })
    else {
        return Vec::new();
    };
    let Some((hdr_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (normalize_header_key(v), c))
            .collect();
        let has_cod = map.contains_key("codmun") || map.contains_key("cod_munic");
        has_cod.then_some((idx, map))
    }) else {
        return Vec::new();
    };
    let i_cod = headers
        .get("codmun")
        .or_else(|| headers.get("cod_munic"))
        .copied()
        .unwrap_or(0);

    let find_col = |keys: &[&str]| keys.iter().find_map(|k| headers.get(*k).copied());
    let (d_cols, i_cols) = if year <= 2023 {
        (
            (
                find_col(&["mreh0111", "mreh011"]),
                find_col(&["mreh0112", "mreh012"]),
                find_col(&["mreh0113", "mreh013"]),
                find_col(&["mreh0115", "mreh015"]),
                find_col(&["mreh0116", "mreh016"]),
            ),
            (
                find_col(&["mreh0311", "mreh031"]),
                find_col(&["mreh0312", "mreh032"]),
                find_col(&["mreh0313", "mreh033"]),
                find_col(&["mreh0315", "mreh035"]),
                find_col(&["mreh0316", "mreh036"]),
            ),
        )
    } else {
        (
            (
                find_col(&["mreh011", "mreh0111"]),
                find_col(&["mreh012", "mreh0112"]),
                find_col(&["mreh013", "mreh0113"]),
                find_col(&["mreh015", "mreh0115"]),
                find_col(&["mreh016", "mreh0116"]),
            ),
            (
                find_col(&["mreh031", "mreh0311"]),
                find_col(&["mreh032", "mreh0312"]),
                find_col(&["mreh033", "mreh0313"]),
                find_col(&["mreh035", "mreh0315"]),
                find_col(&["mreh036", "mreh0316"]),
            ),
        )
    };
    let i_ind_exists = find_col(&["mreh02"]);

    let parse_int_cell = |row: &[String], col: Option<usize>| -> Option<f64> {
        let raw = col.and_then(|i| row.get(i))?.trim();
        if raw.is_empty() || raw == "-" {
            return None;
        }
        let norm = normalize_pt_ascii(raw);
        if norm.contains("recus") || norm.contains("nao inform") || norm.contains("nao aplic") {
            return None;
        }
        let cleaned = raw.replace(',', ".");
        cleaned
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && (*v - v.round()).abs() < 1e-4)
            .map(f64::round)
    };

    let mut out = Vec::new();
    for row in rows.iter().skip(hdr_idx + 1) {
        let Some(ibge7) = row.get(i_cod).and_then(|c| parse_ibge7_cell(c)) else {
            continue;
        };
        let d_est = parse_int_cell(row, d_cols.0);
        let d_clt = parse_int_cell(row, d_cols.1);
        let d_com = parse_int_cell(row, d_cols.2);
        let d_sem = parse_int_cell(row, d_cols.3);
        let d_tot = parse_int_cell(row, d_cols.4);

        for (metric_key, val_opt) in [
            ("munic_rh_direta_estatutarios", d_est),
            ("munic_rh_direta_clt", d_clt),
            ("munic_rh_direta_comissionados", d_com),
            ("munic_rh_direta_sem_vinculo", d_sem),
            ("munic_rh_direta_total", d_tot),
        ] {
            if let Some(value) = val_opt {
                out.push(MunicPoint {
                    ibge7: ibge7.clone(),
                    year,
                    metric_key,
                    value,
                    unit: "servidores",
                    source_url,
                });
            }
        }
        if let (Some(com), Some(sem), Some(tot)) = (d_com, d_sem, d_tot)
            && tot > 0.0
        {
            out.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_rh_direta_precarios_pct",
                value: ((com + sem) / tot) * 100.0,
                unit: "%",
                source_url,
            });
        }

        let ind_explicit_no = i_ind_exists
            .and_then(|i| row.get(i))
            .map(|s| normalize_pt_ascii(s))
            .is_some_and(|n| n.starts_with("nao"));
        if !ind_explicit_no {
            for (metric_key, col) in [
                ("munic_rh_indireta_estatutarios", i_cols.0),
                ("munic_rh_indireta_clt", i_cols.1),
                ("munic_rh_indireta_comissionados", i_cols.2),
                ("munic_rh_indireta_sem_vinculo", i_cols.3),
                ("munic_rh_indireta_total", i_cols.4),
            ] {
                if let Some(value) = parse_int_cell(row, col) {
                    out.push(MunicPoint {
                        ibge7: ibge7.clone(),
                        year,
                        metric_key,
                        value,
                        unit: "servidores",
                        source_url,
                    });
                }
            }
        }
    }
    out
}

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

/// Sincroniza IBGE MUNIC 2023 e 2024 (priorizando cache em `data/raw/ibge_munic/`).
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

// ============================================================================
// 2) Atlas Digital S2iD (Desastres & Decretos)
// ============================================================================

#[derive(Debug, Default, Clone)]
pub(crate) struct S2idMunYearAgg {
    pub registros: usize,
    pub reconhecidos: usize,
    pub nao_reconhecidos: usize,
    pub em_analise: usize,
    pub decretos_se: usize,
    pub decretos_ecp: usize,
    pub has_decree_type_col: bool,
    pub danos_humanos_diretos: f64,
    pub obitos: f64,
    pub obitos_observed: bool,
    pub prejuizo_economico_brl: f64,
    pub has_dm: bool,
    pub has_pe: bool,
    pub maior_evento_brl: Option<f64>,
    pub atraso_registro_dias_sum: i64,
    pub atraso_registro_count: usize,
    pub cobrade_grupos: BTreeMap<String, usize>,
}

fn classify_cobrade_group(grupo_raw: Option<&str>, cobrade_raw: Option<&str>) -> &'static str {
    if let Some(raw) = grupo_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_pt_ascii(raw);
        if norm.contains("hidrol") {
            return "hidrologico";
        }
        if norm.contains("climat") {
            return "climatologico";
        }
        if norm.contains("meteor") {
            return "meteorologico";
        }
        if norm.contains("geol") {
            return "geologico";
        }
        if norm.contains("biol") {
            return "biologico";
        }
        if norm.contains("tecnol") {
            return "tecnologico";
        }
        if norm == "outros" || norm == "outro" {
            return "outros";
        }
    }
    if let Some(raw) = cobrade_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let d = digits_only(raw);
        if d.starts_with("11") {
            return "geologico";
        }
        if d.starts_with("12") {
            return "hidrologico";
        }
        if d.starts_with("13") {
            return "meteorologico";
        }
        if d.starts_with("14") {
            return "climatologico";
        }
        if d.starts_with("15") {
            return "biologico";
        }
        if d.starts_with('2') {
            return "tecnologico";
        }
    }
    "nao_classificado"
}

fn parse_s2id_naive_date(raw: &str) -> Option<NaiveDate> {
    let t = raw.trim();
    let head = t.get(0..10)?;
    NaiveDate::parse_from_str(head, "%d/%m/%Y")
        .or_else(|_| NaiveDate::parse_from_str(head, "%Y-%m-%d"))
        .ok()
}

fn extract_year_br_date(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.len() >= 10 {
        if let Some(yr_part) = t.get(6..10)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(y) = yr_part.parse::<i64>()
            && (1990..=2050).contains(&y)
        {
            return Some(y);
        }
        if let Some(yr_part) = t.get(0..4)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(y) = yr_part.parse::<i64>()
            && (1990..=2050).contains(&y)
        {
            return Some(y);
        }
    }
    None
}

pub(crate) fn stream_parse_s2id_csv<R: BufRead>(
    reader: &mut R,
) -> StoreResult<(usize, S2idAggMap)> {
    let mut buf = Vec::with_capacity(8192);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho S2iD: {e}")))?
        == 0
    {
        return Ok((0, BTreeMap::new()));
    }

    let hdr = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&hdr);
    let headers: HashMap<String, usize> = parse_delimited_line(&hdr, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let i_ibge = headers
        .get("cod_ibge_mun")
        .or_else(|| headers.get("codigo_ibge"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Cod_IBGE_Mun ausente no CSV S2iD.")))?;
    let i_data_evento = headers.get("data_evento").copied();
    let i_data_reg = headers.get("data_registro").copied();
    let i_status = headers.get("status").copied();
    let i_tipo_decreto = headers
        .get("tipo_decreto")
        .or_else(|| headers.get("classificacao_decreto"))
        .or_else(|| headers.get("situacao_decreto"))
        .or_else(|| headers.get("tipo_de_decreto"))
        .copied();
    let i_dh = headers.get("dh_total_danos_humanos_diretos").copied();
    let i_dh_mortos = headers.get("dh_mortos").copied();
    let i_grupo = headers
        .get("grupo_de_desastre")
        .or_else(|| headers.get("grupo_desastre"))
        .copied();
    let i_cobrade = headers.get("cobrade").copied();
    let i_dm_val = headers.get("dm_total_danos_materiais").copied();
    let i_pe_total = headers.get("pe_plepr").copied();

    let mut rows_read = 0_usize;
    let mut agg: BTreeMap<(String, i64), S2idMunYearAgg> = BTreeMap::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha S2iD: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;

        let cols = parse_delimited_line(&line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());

        let Some(ibge7) = get(Some(i_ibge)).and_then(parse_ibge7_cell) else {
            continue;
        };
        let year = get(i_data_evento)
            .and_then(extract_year_br_date)
            .or_else(|| get(i_data_reg).and_then(extract_year_br_date));
        let Some(yr) = year else {
            continue;
        };

        let entry = agg.entry((ibge7, yr)).or_default();
        entry.registros += 1;

        let mut is_recognized_decree = false;
        if let Some(st) = get(i_status) {
            let st_norm = normalize_pt_ascii(st);
            if st_norm.contains("nao reconhec") || st_norm.contains("indeferid") {
                entry.nao_reconhecidos += 1;
            } else if st_norm.contains("em analise") || st_norm.contains("analise") || st_norm.contains("em instrucao") {
                entry.em_analise += 1;
            } else if st_norm.contains("reconhec") || st_norm.contains("homolog") {
                entry.reconhecidos += 1;
                is_recognized_decree = true;
            }
        }
        if let Some(tipo_raw) = get(i_tipo_decreto) {
            let tipo_norm = normalize_pt_ascii(tipo_raw);
            if !tipo_norm.is_empty() {
                entry.has_decree_type_col = true;
                if is_recognized_decree || i_status.is_none() {
                    if tipo_norm == "se"
                        || tipo_norm.contains("situacao de emergencia")
                        || tipo_norm.contains("situacao emergencia")
                    {
                        entry.decretos_se += 1;
                    } else if tipo_norm == "ecp" || tipo_norm.contains("calamidade") {
                        entry.decretos_ecp += 1;
                    }
                }
            }
        }
        if let Some(dh) = get(i_dh).and_then(parse_br_float)
            && dh >= 0.0
        {
            entry.danos_humanos_diretos += dh;
        }
        if let Some(mortos) = get(i_dh_mortos).and_then(parse_br_float)
            && mortos >= 0.0
        {
            entry.obitos += mortos;
            entry.obitos_observed = true;
        }
        let grp = classify_cobrade_group(get(i_grupo), get(i_cobrade));
        *entry.cobrade_grupos.entry(grp.to_owned()).or_insert(0) += 1;
        if let (Some(ev_raw), Some(reg_raw)) = (get(i_data_evento), get(i_data_reg))
            && let (Some(ev_d), Some(reg_d)) =
                (parse_s2id_naive_date(ev_raw), parse_s2id_naive_date(reg_raw))
        {
            let delay_days = (reg_d - ev_d).num_days();
            if delay_days >= 0 {
                entry.atraso_registro_dias_sum += delay_days;
                entry.atraso_registro_count += 1;
            }
        }
        let dm = get(i_dm_val)
            .and_then(parse_br_float)
            .filter(|v| v.is_finite() && *v >= 0.0);
        let pe = get(i_pe_total)
            .and_then(parse_br_float)
            .filter(|v| v.is_finite() && *v >= 0.0);
        if dm.is_some() || pe.is_some() {
            entry.has_dm |= dm.is_some();
            entry.has_pe |= pe.is_some();
            let event_loss = dm.unwrap_or(0.0) + pe.unwrap_or(0.0);
            entry.prejuizo_economico_brl += event_loss;
            entry.maior_evento_brl = Some(
                entry
                    .maior_evento_brl
                    .map_or(event_loss, |cur| cur.max(event_loss)),
            );
        }
    }

    Ok((rows_read, agg))
}

pub(crate) fn persist_s2id_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<(String, i64), S2idMunYearAgg>,
    payload_sha256: &str,
    uf_filter: Option<&str>,
) -> StoreResult<(usize, usize, Option<i64>)> {
    let (mun_by_ibge, _) = load_mun_maps(db, uf_filter)?;
    let max_year = agg.keys().map(|(_, yr)| *yr).max();
    let closed_ref_year = agg
        .keys()
        .map(|(_, yr)| *yr)
        .filter(|yr| !max_year.is_some_and(|my| *yr == my && my >= 2025))
        .max();
    let now = utc_now_iso();
    let src_name = "MDR / Defesa Civil — Atlas Digital S2iD (1991–2025)";

    let mut by_tid: BTreeMap<String, Vec<(i64, &S2idMunYearAgg)>> = BTreeMap::new();
    for ((ibge7, yr), stats) in agg {
        if let Some(tid) = mun_by_ibge.get(ibge7) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
        }
    }

    let mut all_tids: BTreeSet<String> = mun_by_ibge.values().cloned().collect();
    for tid in by_tid.keys() {
        all_tids.insert(tid.clone());
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        tx.execute(
            "DELETE FROM territory_indicators WHERE metric_key = 's2id_prejuizo_economico_brl' AND reference_year <= 1994",
            &[],
        )?;
        for tid in &all_tids {
            if let Some(series) = by_tid.get(tid) {
                let mut total_recs = 0_i64;
                let mut latest_yr = 0_i64;
                let mut has_provisional = false;
                let mut saw_closed_ref = false;

                for (yr, st) in series {
                    latest_yr = latest_yr.max(*yr);
                    if closed_ref_year == Some(*yr) {
                        saw_closed_ref = true;
                    }
                    total_recs = total_recs.saturating_add(st.registros as i64);
                    let is_prov = max_year.is_some_and(|my| *yr == my && my >= 2025);
                    has_provisional |= is_prov;
                    let yr_str = yr.to_string();

                    let mut metrics: Vec<(String, f64, &'static str)> = vec![
                        (String::from("s2id_desastres_registros"), st.registros as f64, "ocorrencias"),
                        (String::from("s2id_desastres_reconhecidos"), st.reconhecidos as f64, "decretos"),
                        (String::from("s2id_decretos_nao_reconhecidos"), st.nao_reconhecidos as f64, "decretos"),
                        (String::from("s2id_decretos_em_analise"), st.em_analise as f64, "decretos"),
                        (String::from("s2id_danos_humanos_diretos"), st.danos_humanos_diretos, "pessoas"),
                    ];
                    if st.has_decree_type_col {
                        metrics.push((String::from("s2id_decretos_se"), st.decretos_se as f64, "decretos"));
                        metrics.push((String::from("s2id_decretos_ecp"), st.decretos_ecp as f64, "decretos"));
                    }
                    if st.obitos_observed {
                        metrics.push((String::from("s2id_obitos"), st.obitos, "obitos"));
                    }
                    if st.has_dm || st.has_pe {
                        // DEC-066: Plano Real (1995+) em BRL vs 1991-1994 segregado em moeda pré-Real
                        if *yr >= 1995 {
                            metrics.push((
                                String::from("s2id_prejuizo_economico_brl"),
                                st.prejuizo_economico_brl,
                                "BRL",
                            ));
                            if let Some(maior_ev) = st.maior_evento_brl {
                                metrics.push((
                                    String::from("s2id_maior_evento_brl"),
                                    maior_ev,
                                    "BRL",
                                ));
                            }
                        } else if (1991..=1994).contains(yr) {
                            metrics.push((
                                String::from("s2id_prejuizo_economico_pre_real_nominal"),
                                st.prejuizo_economico_brl,
                                "moeda_pre_real",
                            ));
                        }
                    }
                    if st.atraso_registro_count > 0 {
                        metrics.push((
                            String::from("s2id_atraso_registro_medio_dias"),
                            (st.atraso_registro_dias_sum as f64) / (st.atraso_registro_count as f64),
                            "dias",
                        ));
                    }
                    for (grupo, cnt) in &st.cobrade_grupos {
                        if *cnt > 0 {
                            metrics.push((
                                format!("s2id_cobrade_{grupo}_registros"),
                                *cnt as f64,
                                "ocorrencias",
                            ));
                        }
                    }

                    for (key, val, unit) in &metrics {
                        let Some(scaled) = checked_scale_metric_x10000(*val) else {
                            continue;
                        };
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key.as_str()),
                                SqlParam::Int(scaled),
                                SqlParam::from(*unit),
                                SqlParam::Int(*yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let mut prov_yr = latest_yr;
                if let Some(closed_yr) = closed_ref_year
                    && !saw_closed_ref
                {
                    prov_yr = prov_yr.max(closed_yr);
                    let yr_str = closed_yr.to_string();
                    for (key, unit) in [
                        ("s2id_desastres_registros", "ocorrencias"),
                        ("s2id_desastres_reconhecidos", "decretos"),
                    ] {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(0),
                                SqlParam::from(unit),
                                SqlParam::Int(closed_yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(0),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let period = prov_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(total_recs),
                    is_truncated: false,
                    reference_period: Some(&period),
                    is_provisional: has_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "s2id_atlas_desastres",
                    "MDR — Atlas Digital de Desastres S2iD (1991–2025)",
                    "ingested",
                    Some(prov_yr),
                    total_recs,
                    Some(S2ID_ATLAS_CSV_URL),
                    Some(payload_sha256),
                    &format!(
                        "{total_recs} registros S2iD agregados em {} ano(s).",
                        series.len()
                    ),
                    &now,
                    &meta,
                )?;
            } else if !agg.is_empty() {
                if let Some(closed_yr) = closed_ref_year {
                    let yr_str = closed_yr.to_string();
                    for (key, unit) in [
                        ("s2id_desastres_registros", "ocorrencias"),
                        ("s2id_desastres_reconhecidos", "decretos"),
                    ] {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(0),
                                SqlParam::from(unit),
                                SqlParam::Int(closed_yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(0),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let prov_yr = closed_ref_year.or(max_year);
                let period_str = prov_yr.map(|y| y.to_string());
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: period_str.as_deref(),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "s2id_atlas_desastres",
                    "MDR — Atlas Digital de Desastres S2iD (1991–2025)",
                    "measured_zero",
                    prov_yr,
                    0,
                    Some(S2ID_ATLAS_CSV_URL),
                    Some(payload_sha256),
                    "Base oficial Atlas Digital S2iD sem ocorrências registradas até o último exercício fechado (zero medido).",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted, max_year))
}

/// Sincroniza Atlas Digital S2iD (`data/raw/s2id/`).
pub async fn sync_atlas_s2id_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<S2idSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "s2id");
    let csv_path = cache_dir.join("BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv");

    let resolved = match resolve_cached_or_download(
        &csv_path,
        &[S2ID_ATLAS_CSV_URL],
        online,
        120,
        false,
    )
    .await
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Ok(S2idSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(S2ID_ATLAS_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                max_year: None,
                detail: format!(
                    "Cache S2iD ausente em {} e modo offline ativo.",
                    csv_path.display()
                ),
            });
        }
        Err(err) => {
            return Ok(S2idSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(S2ID_ATLAS_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                max_year: None,
                detail: format!("Falha ao baixar Atlas S2iD: {err}"),
            });
        }
    };

    let file = File::open(&resolved.0).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", resolved.0.display()))
    })?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (rows_read, agg) = stream_parse_s2id_csv(&mut reader)?;
    let (muns_updated, indicators_upserted, max_year) =
        persist_s2id_agg_db(db, &agg, &resolved.1, uf_filter)?;

    Ok(S2idSyncReport {
        status: String::from("ingested"),
        source_url: String::from(S2ID_ATLAS_CSV_URL),
        cache_path: Some(resolved.0.display().to_string()),
        payload_sha256: Some(resolved.1),
        rows_read,
        municipalities_updated: muns_updated,
        indicators_upserted,
        max_year,
        detail: format!(
            "Atlas S2iD ingerido: {rows_read} linhas, {indicators_upserted} indicadores em {muns_updated} municípios."
        ),
    })
}

// ============================================================================
// 3) SINISA 2023 (Água, Esgoto, Gestão Municipal — APENAS GET, NUNCA HEAD)
// ============================================================================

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
    let file = File::open(zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir ZIP SINISA {}: {e}", zip_path.display()))
    })?;
    let mut outer = zip::ZipArchive::new(file)
        .map_err(|e| StoreError::BadRequest(format!("ZIP SINISA inválido: {e}")))?;

    let needle_low = filename_needle.to_ascii_lowercase();
    let mut entry_name = None;
    for i in 0..outer.len() {
        if let Ok(e) = outer.by_index(i) {
            let name = e.name().to_owned();
            if name.to_ascii_lowercase().contains(&needle_low)
                && name.to_ascii_lowercase().ends_with(".xlsx")
            {
                entry_name = Some(name);
                break;
            }
        }
    }
    let Some(target) = entry_name else {
        return Ok(BTreeMap::new());
    };
    let mut inner_entry = outer
        .by_name(&target)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler {target}: {e}")))?;
    let mut bytes = Vec::new();
    inner_entry
        .read_to_end(&mut bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao extrair {target}: {e}")))?;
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

/// Sincroniza SINISA 2023 usando exclusivamente requisições `GET` (nunca `HEAD`).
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

// ============================================================================
// 4) SALIC API (MinC / Lei Rouanet — Agregado Municipal Zero-PII)
// ============================================================================

#[derive(Debug, Default, Clone)]
pub(crate) struct SalicMunYearAgg {
    pub projects_count: usize,
    pub valor_aprovado_brl: Option<f64>,
    pub valor_captado_brl: Option<f64>,
    pub valor_solicitado_brl: Option<f64>,
}

fn parse_salic_year(raw_ano: Option<&Value>, raw_data_inicio: Option<&Value>) -> Option<i64> {
    let ano_opt = raw_ano.and_then(|v| match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    });
    if let Some(y) = ano_opt {
        if (1990..=2050).contains(&y) {
            return Some(y);
        }
        if (0..=49).contains(&y) {
            return Some(2000 + y);
        }
        if (50..=99).contains(&y) {
            return Some(1900 + y);
        }
    }
    raw_data_inicio
        .and_then(Value::as_str)
        .and_then(|s| s.trim().get(0..4))
        .and_then(|y| y.parse::<i64>().ok())
        .filter(|y| (1990..=2050).contains(y))
}

fn parse_json_num(raw: Option<&Value>) -> Option<f64> {
    match raw {
        Some(Value::Number(n)) => n.as_f64().filter(|v| v.is_finite() && *v >= 0.0),
        Some(Value::String(s)) => parse_br_float(s).filter(|v| v.is_finite() && *v >= 0.0),
        _ => None,
    }
}

pub(crate) fn compute_salic_is_truncated(
    projects_fetched: usize,
    max_items: usize,
    source_total: Option<i64>,
    had_mid_error: bool,
) -> bool {
    if had_mid_error {
        return true;
    }
    match source_total {
        Some(tot) => (projects_fetched as i64) < tot,
        None => projects_fetched >= max_items,
    }
}

/// Faz parsing de uma página JSON da SALIC API descartando imediatamente `cgccpf`, `proponente`,
/// `nome`, `PRONAC` e textos descritivos (Zero-PII), retornando `(projetos_lidos, total_reportado)`.
pub(crate) fn parse_salic_page_into_agg(
    raw_bytes: &[u8],
    agg: &mut BTreeMap<((String, String), i64), SalicMunYearAgg>,
) -> Result<(usize, Option<i64>), String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON SALIC inválido: {e}"))?;
    let total = val
        .get("total")
        .or_else(|| val.pointer("/_embedded/total"))
        .and_then(Value::as_i64);
    let items = val
        .pointer("/_embedded/projetos")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| String::from("Lista '_embedded.projetos' ausente na resposta SALIC."))?;

    for proj in items {
        let mun = proj
            .get("municipio")
            .and_then(Value::as_str)
            .map(normalize_pt_ascii)
            .unwrap_or_default();
        let uf = proj
            .get("UF")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if mun.is_empty() || uf.len() != 2 {
            continue;
        }
        let Some(yr) = parse_salic_year(proj.get("ano_projeto"), proj.get("data_inicio")) else {
            continue;
        };

        let entry = agg.entry(((mun, uf), yr)).or_default();
        entry.projects_count += 1;
        add_opt_f64(&mut entry.valor_aprovado_brl, parse_json_num(proj.get("valor_aprovado")));
        add_opt_f64(&mut entry.valor_captado_brl, parse_json_num(proj.get("valor_captado")));
        add_opt_f64(&mut entry.valor_solicitado_brl, parse_json_num(proj.get("valor_solicitado")));
    }

    Ok((items.len(), total))
}

pub(crate) fn persist_salic_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), SalicMunYearAgg>,
    payload_sha256: &str,
    uf_filter: Option<&str>,
    source_total_records: Option<i64>,
    is_truncated: bool,
) -> StoreResult<(usize, usize)> {
    let (_, mun_by_name_uf) = load_mun_maps(db, uf_filter)?;
    let now = utc_now_iso();
    let src_name = "MinC — SALIC API v1 (Lei Rouanet, Agregado Municipal Zero-PII)";
    let current_year = i64::from(Utc::now().year());

    let mut by_tid: BTreeMap<String, Vec<(i64, &SalicMunYearAgg)>> = BTreeMap::new();
    let mut max_agg_yr: Option<i64> = None;
    for (((mun_norm, uf), yr), stats) in agg {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
            max_agg_yr = Some(max_agg_yr.map_or(*yr, |m| m.max(*yr)));
        }
    }
    let prov_yr = max_agg_yr.or_else(|| agg.keys().map(|(_, yr)| *yr).max());

    let mut all_tids: BTreeSet<String> = mun_by_name_uf.values().cloned().collect();
    for tid in by_tid.keys() {
        all_tids.insert(tid.clone());
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        for tid in &all_tids {
            if let Some(series) = by_tid.get(tid) {
                let mut total_proj = 0_i64;
                let mut max_yr = 0_i64;
                let mut has_provisional = false;
                for (yr, stats) in series {
                    max_yr = max_yr.max(*yr);
                    total_proj = total_proj.saturating_add(stats.projects_count as i64);
                    let is_prov = *yr >= current_year;
                    has_provisional |= is_prov;
                    let yr_str = yr.to_string();

                    let mut metrics: Vec<(&'static str, f64, &'static str)> = vec![
                        ("salic_projetos_qtd", stats.projects_count as f64, "projetos"),
                    ];
                    if let Some(v) = stats.valor_aprovado_brl {
                        metrics.push(("salic_valor_aprovado_brl", v, "BRL"));
                    }
                    if let Some(v) = stats.valor_captado_brl {
                        metrics.push(("salic_valor_captado_brl", v, "BRL"));
                    }
                    if let Some(v) = stats.valor_solicitado_brl {
                        metrics.push(("salic_valor_solicitado_brl", v, "BRL"));
                    }

                    for (key, val, unit) in metrics {
                        let Some(scaled) = checked_scale_metric_x10000(val) else {
                            continue;
                        };
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(*yr),
                                SqlParam::from(src_name),
                                SqlParam::from(SALIC_PROJETOS_URL),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let period = max_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated,
                    reference_period: Some(&period),
                    is_provisional: has_provisional,
                    budget_basis: None,
                };
                let detail = if is_truncated {
                    format!(
                        "{total_proj} projetos SALIC agregados por município/ano (Zero-PII; recorte truncado — is_truncated=true)."
                    )
                } else {
                    format!("{total_proj} projetos SALIC agregados por município/ano (Zero-PII).")
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "ingested",
                    Some(max_yr),
                    total_proj,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    &detail,
                    &now,
                    &meta,
                )?;
            } else if !is_truncated {
                let period_str = prov_yr.map(|y| y.to_string());
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated: false,
                    reference_period: period_str.as_deref(),
                    is_provisional: prov_yr.is_some_and(|y| y >= current_year),
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "measured_zero",
                    prov_yr,
                    0,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    "Consulta SALIC API completa (is_truncated=false) sem projetos culturais incentivados registrados para este município (zero medido).",
                    &now,
                    &meta,
                )?;
            } else {
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated: true,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "source_unavailable",
                    None,
                    0,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    "Consulta SALIC API truncada antes da conclusão da paginação (is_truncated=true); ausência neste recorte não equivale a zero medido.",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted))
}

/// Sincroniza projetos culturais SALIC (`--limit N` controla teto de registros paginados).
pub async fn sync_salic_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<SalicSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let cache_dir = source_cache_dir(raw_dir, "salic");
    let max_items = limit.unwrap_or(500).max(1);

    let mut agg: BTreeMap<((String, String), i64), SalicMunYearAgg> = BTreeMap::new();
    let mut projects_fetched = 0_usize;
    let mut source_total: Option<i64> = None;
    let mut cache_files: Vec<PathBuf> = Vec::new();
    let mut had_mid_error = false;
    let mut hit_cap_in_cache = false;

    // Prioriza cache local se existir em data/raw/salic/*.json
    if cache_dir.is_dir()
        && let Ok(entries) = std::fs::read_dir(&cache_dir)
    {
        let mut json_paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")))
            .collect();
        json_paths.sort();
        for p in json_paths {
            if projects_fetched >= max_items {
                hit_cap_in_cache = true;
                break;
            }
            match std::fs::read(&p) {
                Ok(bytes) => match parse_salic_page_into_agg(&bytes, &mut agg) {
                    Ok((cnt, tot)) => {
                        projects_fetched += cnt;
                        if tot.is_some() {
                            source_total = tot;
                        }
                        cache_files.push(p);
                    }
                    Err(_) => {
                        had_mid_error = true;
                    }
                },
                Err(_) => {
                    had_mid_error = true;
                }
            }
        }
    }

    if projects_fetched == 0 && online {
        had_mid_error = false;
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SALIC: {e}")))?;
        let mut offset = 0_usize;
        let uf_tag = norm_uf.as_deref().unwrap_or("BR");

        while projects_fetched < max_items {
            let page_limit = (max_items - projects_fetched).min(100);
            let mut url = format!(
                "{SALIC_PROJETOS_URL}?limit={page_limit}&offset={offset}&format=json"
            );
            if let Some(ref uf) = norm_uf {
                url.push_str("&UF=");
                url.push_str(&percent_encode_query(uf));
            }

            let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
                had_mid_error = true;
                break;
            };
            if !(200..300).contains(&status) || bytes.is_empty() {
                had_mid_error = true;
                break;
            }
            let Ok((cnt, tot)) = parse_salic_page_into_agg(&bytes, &mut agg) else {
                had_mid_error = true;
                break;
            };
            if tot.is_some() {
                source_total = tot;
            }
            if cnt == 0 {
                break;
            }
            let _ = std::fs::create_dir_all(&cache_dir);
            let page_path = cache_dir.join(format!("salic_{uf_tag}_offset_{offset}.json"));
            let tmp_path = page_path.with_extension("json.part");
            if std::fs::write(&tmp_path, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp_path, &page_path);
                cache_files.push(page_path);
            }
            projects_fetched += cnt;
            offset += cnt;
            if cnt < page_limit {
                break;
            }
        }
    }

    if projects_fetched == 0 {
        return Ok(SalicSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(SALIC_PROJETOS_URL),
            payload_sha256: None,
            projects_fetched: 0,
            source_total_records: source_total,
            is_truncated: false,
            municipalities_updated: 0,
            indicators_upserted: 0,
            detail: String::from(
                "SALIC API sem cache local em data/raw/salic/ e indisponível ou offline.",
            ),
        });
    }

    let payload_sha256 = if cache_files.is_empty() {
        sha256_hex(b"SALIC_EMPTY")
    } else {
        hash_multiple_files(&cache_files)?
    };
    let is_truncated = compute_salic_is_truncated(
        projects_fetched,
        max_items,
        source_total,
        had_mid_error || hit_cap_in_cache,
    );
    let (muns_updated, indicators_upserted) = persist_salic_agg_db(
        db,
        &agg,
        &payload_sha256,
        norm_uf.as_deref(),
        source_total,
        is_truncated,
    )?;

    Ok(SalicSyncReport {
        status: String::from("ingested"),
        source_url: String::from(SALIC_PROJETOS_URL),
        payload_sha256: Some(payload_sha256),
        projects_fetched,
        source_total_records: source_total,
        is_truncated,
        municipalities_updated: muns_updated,
        indicators_upserted,
        detail: if is_truncated {
            format!(
                "SALIC ingerido (recorte truncado): {projects_fetched} projetos agregados em {muns_updated} municípios (Zero-PII)."
            )
        } else {
            format!(
                "SALIC ingerido: {projects_fetched} projetos agregados em {muns_updated} municípios (Zero-PII)."
            )
        },
    })
}

// ============================================================================
// 5) ISP-RJ (`BaseMunicipioMensal.csv` — Criminalidade RJ Agregada Anual)
// ============================================================================

#[derive(Debug, Default, Clone)]
pub(crate) struct IspRjMunYearAgg {
    pub months_seen: BTreeSet<i64>,
    pub hom_doloso: Option<f64>,
    pub cvli: Option<f64>,
    pub letalidade_violenta: Option<f64>,
    pub feminicidio: Option<f64>,
    pub estupro: Option<f64>,
    pub total_roubos: Option<f64>,
    pub total_furtos: Option<f64>,
    pub registro_ocorrencias: Option<f64>,
}

fn add_opt_f64(acc: &mut Option<f64>, val: Option<f64>) {
    if let Some(v) = val {
        *acc = Some(acc.unwrap_or(0.0) + v);
    }
}

pub(crate) fn stream_parse_isp_rj_csv<R: BufRead>(
    reader: &mut R,
) -> StoreResult<(usize, IspRjAggMap)> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho ISP-RJ: {e}")))?
        == 0
    {
        return Ok((0, BTreeMap::new()));
    }
    let hdr = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&hdr);
    let headers: HashMap<String, usize> = parse_delimited_line(&hdr, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let i_ibge = headers
        .get("fmun_cod")
        .or_else(|| headers.get("cod_mun"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna fmun_cod ausente no CSV ISP-RJ.")))?;
    let i_ano = headers
        .get("ano")
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna ano ausente no CSV ISP-RJ.")))?;
    let i_mes = headers.get("mes").copied();
    let i_hom = headers.get("hom_doloso").copied();
    let i_cvli = headers.get("cvli").copied();
    let i_let = headers.get("letalidade_violenta").copied();
    let i_fem = headers.get("feminicidio").copied();
    let i_est = headers.get("estupro").copied();
    let i_roubos = headers.get("total_roubos").copied();
    let i_furtos = headers.get("total_furtos").copied();
    let i_reg = headers.get("registro_ocorrencias").copied();

    let mut rows_read = 0_usize;
    let mut agg: BTreeMap<(String, i64), IspRjMunYearAgg> = BTreeMap::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ISP-RJ: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;

        let cols = parse_delimited_line(&line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());

        let Some(ibge7) = get(Some(i_ibge)).and_then(parse_ibge7_cell) else {
            continue;
        };
        let Some(ano) = get(Some(i_ano)).and_then(|s| s.parse::<i64>().ok()) else {
            continue;
        };
        if !(1990..=2050).contains(&ano) {
            continue;
        }
        let mes = get(i_mes)
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|m| (1..=12).contains(m));

        let entry = agg.entry((ibge7, ano)).or_default();
        if let Some(m) = mes {
            entry.months_seen.insert(m);
        }
        let num = |idx: Option<usize>| -> Option<f64> {
            get(idx)
                .and_then(parse_br_float)
                .filter(|v| *v >= 0.0)
        };
        add_opt_f64(&mut entry.hom_doloso, num(i_hom));
        add_opt_f64(&mut entry.cvli, num(i_cvli));
        add_opt_f64(&mut entry.letalidade_violenta, num(i_let));
        add_opt_f64(&mut entry.feminicidio, num(i_fem));
        add_opt_f64(&mut entry.estupro, num(i_est));
        add_opt_f64(&mut entry.total_roubos, num(i_roubos));
        add_opt_f64(&mut entry.total_furtos, num(i_furtos));
        add_opt_f64(&mut entry.registro_ocorrencias, num(i_reg));
    }

    Ok((rows_read, agg))
}

pub(crate) fn persist_isp_rj_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<(String, i64), IspRjMunYearAgg>,
    payload_sha256: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let (mun_by_ibge, _) = load_mun_maps(db, Some("RJ"))?;
    let now = utc_now_iso();
    let src_name = "ISP-RJ — Instituto de Segurança Pública (BaseMunicipioMensal)";

    let mut by_tid: BTreeMap<String, Vec<(i64, &IspRjMunYearAgg)>> = BTreeMap::new();
    let mut years = BTreeSet::new();
    for ((ibge7, yr), stats) in agg {
        if let Some(tid) = mun_by_ibge.get(ibge7) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
            years.insert(*yr);
        }
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        for (tid, series) in &by_tid {
            let mut latest_yr = 0_i64;
            let mut latest_prov = false;
            let mut latest_period = String::new();
            let mut total_months = 0_i64;

            for (yr, st) in series {
                latest_yr = latest_yr.max(*yr);
                total_months = total_months.saturating_add(st.months_seen.len() as i64);
                let max_m = st.months_seen.iter().copied().max().unwrap_or(12);
                let is_prov = !st.months_seen.is_empty() && st.months_seen.len() < 12;
                let period = if is_prov {
                    format!("{yr}-01..{max_m:02}")
                } else {
                    yr.to_string()
                };
                if *yr == latest_yr {
                    latest_prov = is_prov;
                    latest_period = period.clone();
                }

                for (annual_key, ytd_key, val_opt) in [
                    ("isp_rj_hom_doloso", "isp_rj_hom_doloso_ytd", st.hom_doloso),
                    ("isp_rj_cvli", "isp_rj_cvli_ytd", st.cvli),
                    ("isp_rj_letalidade_violenta", "isp_rj_letalidade_violenta_ytd", st.letalidade_violenta),
                    ("isp_rj_feminicidio", "isp_rj_feminicidio_ytd", st.feminicidio),
                    ("isp_rj_estupro", "isp_rj_estupro_ytd", st.estupro),
                    ("isp_rj_total_roubos", "isp_rj_total_roubos_ytd", st.total_roubos),
                    ("isp_rj_total_furtos", "isp_rj_total_furtos_ytd", st.total_furtos),
                    ("isp_rj_registro_ocorrencias", "isp_rj_registro_ocorrencias_ytd", st.registro_ocorrencias),
                ] {
                    let Some(val) = val_opt else {
                        continue;
                    };
                    let Some(scaled) = checked_scale_metric_x10000(val) else {
                        continue;
                    };
                    let key = if is_prov { ytd_key } else { annual_key };
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from("ocorrencias"),
                            SqlParam::Int(*yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ISP_RJ_CSV_URL),
                            SqlParam::Int(i64::from(is_prov)),
                            SqlParam::from(&period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            let meta = ProvenanceMeta {
                source_total_records: Some(total_months),
                is_truncated: false,
                reference_period: Some(&latest_period),
                is_provisional: latest_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "isp_rj_seguranca",
                "ISP-RJ — Estatísticas Municipais de Segurança Pública",
                "ingested",
                Some(latest_yr),
                total_months,
                Some(ISP_RJ_CSV_URL),
                Some(payload_sha256),
                &format!(
                    "Séries anuais ISP-RJ consolidadas ({total_months} meses em {} ano(s)).",
                    series.len()
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted, years.into_iter().collect()))
}

/// Sincroniza ISP-RJ `BaseMunicipioMensal.csv` (`data/raw/isp_rj/`).
pub async fn sync_isp_rj_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
) -> StoreResult<IspRjSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "isp_rj");
    let csv_path = cache_dir.join("BaseMunicipioMensal.csv");

    let resolved = match resolve_cached_or_download(
        &csv_path,
        &[ISP_RJ_CSV_URL],
        online,
        60,
        false,
    )
    .await
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Ok(IspRjSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(ISP_RJ_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                years_covered: Vec::new(),
                detail: format!(
                    "Cache ISP-RJ ausente em {} e modo offline ativo.",
                    csv_path.display()
                ),
            });
        }
        Err(err) => {
            return Ok(IspRjSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(ISP_RJ_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                years_covered: Vec::new(),
                detail: format!("Falha ao baixar ISP-RJ: {err}"),
            });
        }
    };

    let file = File::open(&resolved.0).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", resolved.0.display()))
    })?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (rows_read, agg) = stream_parse_isp_rj_csv(&mut reader)?;
    let (muns_updated, indicators_upserted, years_covered) =
        persist_isp_rj_agg_db(db, &agg, &resolved.1)?;

    Ok(IspRjSyncReport {
        status: String::from("ingested"),
        source_url: String::from(ISP_RJ_CSV_URL),
        cache_path: Some(resolved.0.display().to_string()),
        payload_sha256: Some(resolved.1),
        rows_read,
        municipalities_updated: muns_updated,
        indicators_upserted,
        years_covered,
        detail: format!(
            "ISP-RJ ingerido: {rows_read} linhas mensais agregadas em {muns_updated} municípios RJ."
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use capiba_store::db::{init_schema, open_connection};
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_multi_sheet_xlsx(sheets: &[(&str, &str)], shared: &[&str]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();

            let mut ss_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
            );
            for s in shared {
                ss_xml.push_str(&format!("<si><t>{s}</t></si>"));
            }
            ss_xml.push_str("</sst>");
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(ss_xml.as_bytes()).unwrap();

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
    fn multi_sheet_xlsx_parses_munic_and_sinisa_headers() {
        let munic_bytes = build_multi_sheet_xlsx(
            &[
                (
                    "Dicionário",
                    r#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Ignorar</t></is></c></row></sheetData></worksheet>"#,
                ),
                (
                    "Governanca",
                    r#"<worksheet><sheetData>
                        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>
                        <row r="2"><c r="A2"><v>2611606</v></c><c r="B2" t="s"><v>3</v></c><c r="C2" t="s"><v>4</v></c></row>
                    </sheetData></worksheet>"#,
                ),
            ],
            &["Cod Munic", "Mgov01", "Mgov09", "Sim", "Não"],
        );
        let sheets = read_xlsx_named_sheets_from_bytes(&munic_bytes, &["Governanca"]).expect("xlsx");
        let (pts, read_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );
        assert_eq!(read_names, vec!["2024:Governanca"]);
        // 2 item indicators + 3 count indicators; quorum (< 5) omits composite %
        assert_eq!(pts.len(), 5);
        assert!(pts.iter().any(|p| p.metric_key == "munic_lei_acesso_informacao" && (p.value - 1.0).abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "munic_controle_interno" && p.value.abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_atendidos" && (p.value - 1.0).abs() < 1e-6 && p.unit == "itens"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_em_elaboracao" && p.value.abs() < 1e-6 && p.unit == "itens"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_respondidos" && (p.value - 2.0).abs() < 1e-6 && p.unit == "itens"));
        assert!(!pts.iter().any(|p| p.metric_key == "munic_capacidade_institucional_2024_pct"));

        let sinisa_bytes = build_multi_sheet_xlsx(
            &[(
                "Atendimento",
                r#"<worksheet><sheetData>
                    <row r="1"><c r="A1" t="inlineStr"><is><t>SINISA</t></is></c></row>
                    <row r="2"><c r="A2" t="inlineStr"><is><t>cod_IBGE</t></is></c><c r="B2" t="inlineStr"><is><t>IAG0001</t></is></c><c r="C2" t="inlineStr"><is><t>IAG0002</t></is></c></row>
                    <row r="3"><c r="A3"><v>2611606</v></c><c r="B3"><v>94.5</v></c><c r="C3" t="inlineStr"><is><t>Não Calc.- Div/0</t></is></c></row>
                </sheetData></worksheet>"#,
            )],
            &[],
        );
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
    }

    #[test]
    fn s2id_and_isp_rj_csv_aggregate_and_flag_provisional_latest_year() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P1;Recife;PE;10/05/2024;09/05/2024;2611606;Reconhecido;120;50000.50;10000.25
P2;Recife;PE;10/02/2025;09/02/2025;2611606;Registro;5;0;0
";
        let (s_rows, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        assert_eq!(s_rows, 2);
        let a24 = s_agg.get(&(String::from("2611606"), 2024)).unwrap();
        assert_eq!(a24.reconhecidos, 1);
        assert!((a24.prejuizo_economico_brl - 60000.75).abs() < 1e-6);

        let isp_csv = "\
\"fmun_cod\";\"fmun\";\"ano\";\"mes\";\"hom_doloso\";\"cvli\";\"letalidade_violenta\";\"feminicidio\";\"estupro\";\"total_roubos\";\"total_furtos\";\"registro_ocorrencias\"
3304557;\"Rio de Janeiro\";2025;1;50;55;70;2;15;1000;2000;10000
3304557;\"Rio de Janeiro\";2025;2;40;45;60;1;10;900;1800;9000
";
        let (i_rows, i_agg) =
            stream_parse_isp_rj_csv(&mut Cursor::new(isp_csv.as_bytes())).expect("isp");
        assert_eq!(i_rows, 2);
        let rj25 = i_agg.get(&(String::from("3304557"), 2025)).unwrap();
        assert_eq!(rj25.months_seen.len(), 2);
        assert!((rj25.hom_doloso.unwrap() - 90.0).abs() < 1e-6);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-rj', 'br', 'state', 'Rio de Janeiro', '33', '{now}'),
             ('br-rj-rio-de-janeiro', 'br-rj', 'municipality', 'Rio de Janeiro', '3304557', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        let (sm, si, my) = persist_s2id_agg_db(&db, &s_agg, "sha-s2id", None).expect("p s2id");
        assert_eq!(sm, 1);
        assert_eq!(si, 20); // 14 anteriores + 4 (s2id_decretos_nao_reconhecidos e s2id_decretos_em_analise em 2024 e 2025) para Recife + 2 MeasuredZero (2024) para Rio de Janeiro
        assert_eq!(my, Some(2025));

        let rj_prov = db
            .query_opt(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND source_code = 's2id_atlas_desastres'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(rj_prov.get_string(0).unwrap(), "measured_zero");
        assert_eq!(rj_prov.get_i64(1).unwrap(), 0);

        let prov_rows = db
            .query_rows(
                "SELECT reference_year, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_desastres_registros'
                 ORDER BY reference_year ASC",
                &[],
            )
            .expect("q prov");
        assert_eq!(prov_rows[0].get_i64(0).unwrap(), 2024);
        assert_eq!(prov_rows[0].get_i64(1).unwrap(), 0);
        assert_eq!(prov_rows[1].get_i64(0).unwrap(), 2025);
        assert_eq!(prov_rows[1].get_i64(1).unwrap(), 1);

        let (im, ii, yrs) = persist_isp_rj_agg_db(&db, &i_agg, "sha-isp").expect("p isp");
        assert_eq!(im, 1);
        assert_eq!(ii, 8);
        assert_eq!(yrs, vec![2025]);

        let ytd_hom = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_hom_doloso_ytd' AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(ytd_hom.get_i64(0).unwrap(), 900_000);
        assert_eq!(ytd_hom.get_i64(1).unwrap(), 1);
    }

    #[test]
    fn s2id_segregates_pre_real_extracts_obitos_cobrade_and_isp_omits_missing_and_sinisa_ops() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;Grupo_de_Desastre;COBRADE;DH_MORTOS;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P93;Recife;PE;10/05/1993;09/05/1993;2611606;Reconhecido;Hidrológico;12100;2;100;500000;100000
P95;Recife;PE;10/05/1995;09/05/1995;2611606;Reconhecido;Climatológico;14110;0;50;2000;500
";
        let (rows_read, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        assert_eq!(rows_read, 2);
        let a93 = s_agg.get(&(String::from("2611606"), 1993)).unwrap();
        assert!(a93.obitos_observed);
        assert!((a93.obitos - 2.0).abs() < 1e-6);
        assert_eq!(a93.cobrade_grupos.get("hidrologico"), Some(&1));

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-rj', 'br', 'state', 'Rio de Janeiro', '33', '{now}'),
             ('br-rj-rio-de-janeiro', 'br-rj', 'municipality', 'Rio de Janeiro', '3304557', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &s_agg, "sha-s2id-pr", Some("PE")).expect("persist s2id");

        // 1993 must go ONLY to s2id_prejuizo_economico_pre_real_nominal (moeda_pre_real), never s2id_prejuizo_economico_brl
        let brl_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 1993",
                &[],
            )
            .unwrap();
        assert!(brl_93.is_none());
        let pre_real_93 = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_pre_real_nominal' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(pre_real_93.get_i64(0).unwrap(), 6_000_000_000);
        assert_eq!(pre_real_93.get_string(1).unwrap(), "moeda_pre_real");

        let brl_95 = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 1995",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(brl_95.get_i64(0).unwrap(), 25_000_000);
        assert_eq!(brl_95.get_string(1).unwrap(), "BRL");

        let obitos_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_obitos' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(obitos_93, 20_000);

        let cobrade_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_cobrade_hidrologico_registros' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(cobrade_93, 10_000);

        // ISP-RJ: missing cells ("..." / empty) must be omitted (not 0.0), and 12 months -> annual key (not _ytd)
        let mut isp_lines = String::from(
            "\"fmun_cod\";\"fmun\";\"ano\";\"mes\";\"hom_doloso\";\"cvli\";\"letalidade_violenta\";\"feminicidio\";\"estupro\";\"total_roubos\";\"total_furtos\";\"registro_ocorrencias\"\n",
        );
        for m in 1..=12 {
            isp_lines.push_str(&format!(
                "3304557;\"Rio de Janeiro\";2024;{m};10;...;;;-;100;200;1000\n"
            ));
        }
        let (_, isp_agg) =
            stream_parse_isp_rj_csv(&mut Cursor::new(isp_lines.as_bytes())).expect("isp full");
        let rj24 = isp_agg.get(&(String::from("3304557"), 2024)).unwrap();
        assert_eq!(rj24.months_seen.len(), 12);
        assert!(rj24.cvli.is_none());
        assert!(rj24.feminicidio.is_none());
        assert_eq!(rj24.hom_doloso, Some(120.0));
        let (_, isp_ins, _) = persist_isp_rj_agg_db(&db, &isp_agg, "sha-isp-24").expect("p isp 24");
        assert_eq!(isp_ins, 4); // only the 4 populated metrics (estupro="-", cvli="...", and empty cells are omitted), NOT 8
        let cvli_row = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_cvli' AND reference_year = 2024",
                &[],
            )
            .unwrap();
        assert!(cvli_row.is_none());
        let hom_24 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_hom_doloso' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(hom_24.get_i64(0).unwrap(), 1_200_000);
        assert_eq!(hom_24.get_i64(1).unwrap(), 0);

        // SINISA 2023 operational metrics (perdas, intermitência, esgoto tratado)
        let sinisa_op_bytes = build_multi_sheet_xlsx(
            &[
                (
                    "Estruturais e Operacionais",
                    r#"<worksheet><sheetData>
                        <row r="1"><c r="A1" t="inlineStr"><is><t>cod_IBGE</t></is></c><c r="B1" t="inlineStr"><is><t>IAG2013</t></is></c><c r="C1" t="inlineStr"><is><t>IAG3001</t></is></c><c r="D1" t="inlineStr"><is><t>IES1008</t></is></c><c r="E1" t="inlineStr"><is><t>IES1009</t></is></c></row>
                        <row r="2"><c r="A2"><v>2611606</v></c><c r="B2"><v>42.5</v></c><c r="C2"><v>150</v></c><c r="D2"><v>55.2</v></c><c r="E2"><v>88.4</v></c></row>
                    </sheetData></worksheet>"#,
                ),
            ],
            &[],
        );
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
        assert!(pts.iter().any(|p| p.metric_key == "sinisa_agua_perdas_distribuicao_pct" && (p.value - 42.5).abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "sinisa_agua_intermitencia_paralisacoes_economias" && (p.value - 150.0).abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "sinisa_esgoto_tratado_agua_consumida_pct" && (p.value - 55.2).abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "sinisa_esgoto_tratado_coletado_pct" && (p.value - 88.4).abs() < 1e-6));
    }

    #[test]
    fn salic_parser_aggregates_zero_pii_and_discards_cpf_proponente() {
        let payload = br#"{
          "total": 200,
          "_embedded": {
            "projetos": [
              {
                "PRONAC": "2616878",
                "nome": "Festival Pessoal",
                "cgccpf": "***551486**",
                "proponente": "Pessoa Fisica Fulano",
                "UF": "MG",
                "municipio": "Itabirito",
                "ano_projeto": "26",
                "valor_solicitado": 100000.0,
                "valor_aprovado": 80000.5,
                "valor_captado": 25000.0
              },
              {
                "PRONAC": "2616879",
                "cgccpf": "12345678000199",
                "proponente": "Outro Proponente",
                "UF": "MG",
                "municipio": "Itabirito",
                "ano_projeto": "2026",
                "valor_solicitado": 50000.0,
                "valor_aprovado": 40000.0,
                "valor_captado": 10000.0
              }
            ]
          }
        }"#;
        let mut agg = BTreeMap::new();
        let (cnt, tot) = parse_salic_page_into_agg(payload, &mut agg).expect("salic");
        assert_eq!(cnt, 2);
        assert_eq!(tot, Some(200));
        let st = agg
            .get(&((String::from("itabirito"), String::from("MG")), 2026))
            .expect("itabirito 2026");
        assert_eq!(st.projects_count, 2);
        assert!((st.valor_aprovado_brl.unwrap() - 120000.5).abs() < 1e-6);
        assert!((st.valor_captado_brl.unwrap() - 35000.0).abs() < 1e-6);
    }

    #[test]
    fn munic_negates_structure_absence_isolates_in_progress_and_enforces_quorum() {
        for neg in [
            "Inexistente",
            "Sem estrutura",
            "Não há",
            "Nenhum",
            "Nenhuma",
            "Não existe",
            "Não possui",
            "Não",
        ] {
            assert_eq!(
                parse_munic_indicator_value(neg, true),
                MunicAnswer::No,
                "structure negation '{neg}' must map to No, never Yes"
            );
        }
        assert_eq!(
            parse_munic_indicator_value("Secretaria exclusiva", true),
            MunicAnswer::Yes
        );
        assert_eq!(
            parse_munic_indicator_value("Setor subordinado a outra secretaria", true),
            MunicAnswer::Yes
        );
        for missing in ["Recusa", "Não informou", "Não sabe", "Não aplicável", "-", ""] {
            assert_eq!(
                parse_munic_indicator_value(missing, true),
                MunicAnswer::Missing,
                "missing token '{missing}' must map to Missing"
            );
        }
        assert_eq!(
            parse_munic_indicator_value("Em elaboração", false),
            MunicAnswer::InProgress
        );

        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governanca"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("mgov01"),
                    String::from("mgov09"),
                    String::from("mgov36"),
                ],
                // City A: 2 Yes, 1 Recusa (plus 3 more on Transporte below -> 5 answered of 6)
                vec![
                    String::from("2611606"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Recusa"),
                ],
                // City B: 2 Yes, 1 Missing here + 3 Missing on Transporte -> 2 answered (< 5 quorum)
                vec![
                    String::from("2609600"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Não informou"),
                ],
            ],
        );
        sheets.insert(
            String::from("Transporte e mobilidade urbana"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("mtra01"),
                    String::from("mtra07"),
                    String::from("mtra10"),
                ],
                // City A: structure="Inexistente" (No), plano="Em elaboração" (InProgress), conselho="Não" (No)
                vec![
                    String::from("2611606"),
                    String::from("Inexistente"),
                    String::from("Em elaboração"),
                    String::from("Não"),
                ],
                // City B: all missing
                vec![
                    String::from("2609600"),
                    String::from("Recusa"),
                    String::from("Não sabe"),
                    String::from("-"),
                ],
            ],
        );

        let (pts, _) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );

        // No Stevens 0.5 value anywhere
        assert!(!pts.iter().any(|p| (p.value - 0.5).abs() < 1e-6));

        // City A checks
        let a_pts: Vec<&MunicPoint> = pts.iter().filter(|p| p.ibge7 == "2611606").collect();
        assert!(a_pts
            .iter()
            .any(|p| p.metric_key == "munic_orgao_transporte" && p.value.abs() < 1e-6));
        assert!(!a_pts.iter().any(|p| p.metric_key == "munic_plano_transporte"));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_atendidos" && (p.value - 2.0).abs() < 1e-6 && p.unit == "itens"
        }));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_em_elaboracao" && (p.value - 1.0).abs() < 1e-6 && p.unit == "itens"
        }));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_respondidos" && (p.value - 5.0).abs() < 1e-6 && p.unit == "itens"
        }));
        // Strictly binary Yes / answered * 100.0 = 2 / 5 * 100 = 40.0 (never (2 + 0.5)/5 * 100 = 50.0)
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_capacidade_institucional_2024_pct" && (p.value - 40.0).abs() < 1e-6
        }));

        // City B checks (answered = 2 < 5 quorum -> omits %)
        let b_pts: Vec<&MunicPoint> = pts.iter().filter(|p| p.ibge7 == "2609600").collect();
        assert!(b_pts.iter().any(|p| {
            p.metric_key == "munic_itens_atendidos" && (p.value - 2.0).abs() < 1e-6
        }));
        assert!(b_pts.iter().any(|p| {
            p.metric_key == "munic_itens_respondidos" && (p.value - 2.0).abs() < 1e-6
        }));
        assert!(!b_pts
            .iter()
            .any(|p| p.metric_key == "munic_capacidade_institucional_2024_pct"));
    }

    #[test]
    fn s2id_missing_dm_pe_omits_zero_tracks_max_event_and_purges_pre_real_brl() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P_MISS;Olinda;PE;10/05/2024;09/05/2024;2609600;Reconhecido;10;;
P_EV1;Recife;PE;10/01/2024;09/01/2024;2611606;Reconhecido;20;10000;5000
P_EV2;Recife;PE;10/03/2024;09/03/2024;2611606;Reconhecido;30;40000;
P_EV3;Recife;PE;10/06/2024;09/06/2024;2611606;Reconhecido;5;;2000
";
        let (_, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        let olinda = s_agg.get(&(String::from("2609600"), 2024)).unwrap();
        assert!(!olinda.has_dm);
        assert!(!olinda.has_pe);
        assert!(olinda.maior_evento_brl.is_none());

        let recife = s_agg.get(&(String::from("2611606"), 2024)).unwrap();
        assert!(recife.has_dm);
        assert!(recife.has_pe);
        assert!((recife.prejuizo_economico_brl - 57000.0).abs() < 1e-6);
        assert!((recife.maior_evento_brl.unwrap() - 40000.0).abs() < 1e-6);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');
             INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, is_provisional, reference_period, updated_at
             ) VALUES (
                'br-pe-recife', 's2id_prejuizo_economico_brl', 9990000, 'BRL', 1993,
                'legacy', 'https://example.invalid', 0, '1993', '{now}'
             );"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &s_agg, "sha-s2id-missing", Some("PE")).expect("persist");

        // Legacy pre-1995 s2id_prejuizo_economico_brl must be purged
        let legacy = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE metric_key = 's2id_prejuizo_economico_brl' AND reference_year <= 1994",
                &[],
            )
            .unwrap();
        assert!(legacy.is_none());

        // Olinda missing dm/pe must NOT fabricate 0.0
        let olinda_brl = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_prejuizo_economico_brl'",
                &[],
            )
            .unwrap();
        assert!(olinda_brl.is_none());
        let olinda_max = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_maior_evento_brl'",
                &[],
            )
            .unwrap();
        assert!(olinda_max.is_none());

        // Recife has sum = 57,000 and max single event = 40,000
        let recife_sum = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_sum, 570_000_000);
        let recife_max = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_maior_evento_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_max, 400_000_000);
    }

    #[tokio::test]
    async fn salic_null_numbers_truncation_provisional_and_full_uf_provenance() {
        assert_eq!(parse_json_num(Some(&Value::Null)), None);
        assert_eq!(parse_json_num(Some(&Value::String(String::from("N/A")))), None);
        assert_eq!(parse_json_num(None), None);
        assert_eq!(parse_json_num(Some(&serde_json::json!(0))), Some(0.0));

        // Truncation matrix
        assert!(compute_salic_is_truncated(10, 500, None, true));
        assert!(compute_salic_is_truncated(500, 500, None, false));
        assert!(compute_salic_is_truncated(500, 500, Some(1000), false));
        assert!(!compute_salic_is_truncated(2, 500, Some(2), false));

        let current_yr = i64::from(Utc::now().year());
        let payload_curr = serde_json::json!({
            "_embedded": {
                "projetos": [
                    {
                        "UF": "MG",
                        "municipio": "Itabirito",
                        "ano_projeto": current_yr,
                        "valor_solicitado": 1000.0,
                        "valor_aprovado": null,
                        "valor_captado": "invalid"
                    },
                    {
                        "UF": "MG",
                        "municipio": "Itabirito",
                        "ano_projeto": 2020,
                        "valor_solicitado": 500.0,
                        "valor_aprovado": 400.0,
                        "valor_captado": 200.0
                    }
                ]
            }
        });
        let raw_curr = serde_json::to_vec(&payload_curr).unwrap();
        let mut agg = BTreeMap::new();
        let (cnt, tot) = parse_salic_page_into_agg(&raw_curr, &mut agg).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(tot, None);

        let st_curr = agg
            .get(&((String::from("itabirito"), String::from("MG")), current_yr))
            .unwrap();
        assert_eq!(st_curr.projects_count, 1);
        assert_eq!(st_curr.valor_solicitado_brl, Some(1000.0));
        assert_eq!(st_curr.valor_aprovado_brl, None);
        assert_eq!(st_curr.valor_captado_brl, None);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-mg', 'br', 'state', 'Minas Gerais', '31', '{now}'),
             ('br-mg-itabirito', 'br-mg', 'municipality', 'Itabirito', '3131901', '{now}'),
             ('br-mg-bh', 'br-mg', 'municipality', 'Belo Horizonte', '3106200', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);

        // Complete run (is_truncated = false): null metrics omitted, current year provisional=1, 2020 provisional=0, BH measured_zero
        persist_salic_agg_db(&db, &agg, "sha-salic-full", Some("MG"), Some(2), false).unwrap();

        let null_aprov = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_valor_aprovado_brl' AND reference_year = ?1",
                &[SqlParam::Int(current_yr)],
            )
            .unwrap();
        assert!(null_aprov.is_none());

        let prov_curr = db
            .query_opt(
                "SELECT is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_projetos_qtd' AND reference_year = ?1",
                &[SqlParam::Int(current_yr)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(prov_curr, 1);

        let prov_2020 = db
            .query_opt(
                "SELECT is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_projetos_qtd' AND reference_year = 2020",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(prov_2020, 0);

        let bh_complete = db
            .query_opt(
                "SELECT status, is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-mg-bh' AND source_code = 'salic_rouanet_cultura'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(bh_complete.get_string(0).unwrap(), "measured_zero");
        assert_eq!(bh_complete.get_i64(1).unwrap(), 0);

        // Truncated run (is_truncated = true): BH must be source_unavailable (never measured_zero)
        persist_salic_agg_db(&db, &agg, "sha-salic-trunc", Some("MG"), None, true).unwrap();
        let bh_trunc = db
            .query_opt(
                "SELECT status, is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-mg-bh' AND source_code = 'salic_rouanet_cultura'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(bh_trunc.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(bh_trunc.get_i64(1).unwrap(), 1);

        // End-to-end sync_salic_db cache test: mid-read corrupt JSON page sets is_truncated=true
        let tmp_dir = std::env::temp_dir().join(format!("capiba_salic_test_{}", std::process::id()));
        let salic_cache = tmp_dir.join("salic");
        std::fs::create_dir_all(&salic_cache).unwrap();
        std::fs::write(salic_cache.join("salic_00.json"), &raw_curr).unwrap();
        std::fs::write(salic_cache.join("salic_01.json"), b"{corrupt json").unwrap();

        let rep = sync_salic_db(&db, &tmp_dir, false, Some("MG"), Some(500))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(rep.is_truncated);
    }

    #[test]
    fn munic_normalizes_accented_sheets_and_flags_dynamic_truncation_with_sinisa() {
        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governança"),
            vec![
                vec![String::from("CodMun"), String::from("mgov01")],
                vec![String::from("2611606"), String::from("Sim")],
            ],
        );
        sheets.insert(
            String::from("Habitação"),
            vec![
                vec![String::from("CodMun"), String::from("mhab01")],
                vec![String::from("2611606"), String::from("Secretaria exclusiva")],
            ],
        );
        let (pts, read_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );
        assert_eq!(read_names, vec!["2024:Governanca", "2024:Habitacao"]);
        assert!(pts.iter().any(|p| p.metric_key == "munic_lei_acesso_informacao"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_orgao_habitacao"));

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

        persist_munic_points_db(&db, &pts, "sha-munic-trunc", None, true).expect("munic trunc");
        let munic_trunc = db
            .query_opt(
                "SELECT is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_munic_capacidade'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(munic_trunc, 1);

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

    #[test]
    fn s2id_emits_unclassified_cobrade_delay_and_updates_prov_year_for_closed_zero() {
        // Olinda só tem ocorrência em 2010 com COBRADE desconhecido e atraso de 10 dias;
        // Recife tem ocorrência em 2024 (closed_ref_year = 2024).
        // Para Olinda, !saw_closed_ref gera registros 0 em 2024 e proveniência deve registrar 2024 (não 2010!).
        let csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;Grupo_de_Desastre;COBRADE;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P1;Olinda;PE;20/05/2010;10/05/2010;2609600;Reconhecido;;;5;100;0
P2;Recife;PE;12/05/2024;10/05/2024;2611606;Reconhecido;Hidrológico;12100;10;200;0
";
        let (_, agg) = stream_parse_s2id_csv(&mut Cursor::new(csv.as_bytes())).expect("parse");
        let olinda_2010 = agg.get(&(String::from("2609600"), 2010)).unwrap();
        assert_eq!(olinda_2010.cobrade_grupos.get("nao_classificado"), Some(&1));
        assert_eq!(olinda_2010.atraso_registro_dias_sum, 10);
        assert_eq!(olinda_2010.atraso_registro_count, 1);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &agg, "sha-s2id-fix", Some("PE")).expect("persist");

        let unclass = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_cobrade_nao_classificado_registros' AND reference_year = 2010",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(unclass, 10_000);

        let delay = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_atraso_registro_medio_dias' AND reference_year = 2010",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(delay, 100_000);

        let (prov_yr, prov_period): (Option<i64>, Option<String>) = db
            .query_opt(
                "SELECT reference_year, reference_period FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 's2id_atlas_desastres'",
                &[],
            )
            .unwrap()
            .map(|r| (r.get_opt_i64(0).unwrap(), r.get_opt_string(1).unwrap()))
            .unwrap();
        assert_eq!(prov_yr, Some(2024));
        assert_eq!(prov_period.as_deref(), Some("2024"));
    }

    #[test]
    fn parses_munic_council_deliberative_and_meetings_quality() {
        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governanca"),
            vec![
                vec![String::from("CodMun"), String::from("mgov272"), String::from("mgov28")],
                vec![String::from("2611606"), String::from("Sim"), String::from("6")],
                vec![String::from("2609600"), String::from("Não"), String::from("0")],
            ],
        );
        sheets.insert(
            String::from("Habitacao"),
            vec![
                vec![String::from("CodMun"), String::from("mhab112"), String::from("mhab12")],
                vec![String::from("2611606"), String::from("Não"), String::from("4.0")],
                vec![String::from("2609600"), String::from("-"), String::from("-")],
            ],
        );
        let pts = parse_munic_council_quality(
            &sheets,
            MUNIC_2024_COUNCIL_QUALITY_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
        );
        let get = |ibge: &str, key: &str| -> Option<f64> {
            pts.iter()
                .find(|p| p.ibge7 == ibge && p.metric_key == key)
                .map(|p| p.value)
        };
        assert_eq!(get("2611606", "munic_conselhos_deliberativos_count"), Some(1.0));
        assert_eq!(get("2611606", "munic_conselhos_ativos_12m_count"), Some(2.0));
        assert_eq!(get("2611606", "munic_conselhos_reunioes_12m_total"), Some(10.0));
        assert_eq!(get("2609600", "munic_conselhos_deliberativos_count"), Some(0.0));
        assert_eq!(get("2609600", "munic_conselhos_ativos_12m_count"), Some(0.0));
        assert_eq!(get("2609600", "munic_conselhos_reunioes_12m_total"), Some(0.0));
    }

    #[test]
    fn s2id_status_whitelist_excludes_plain_registro_and_splits_nao_reconhecido_em_analise() {
        let csv = concat!(
            "Cod_IBGE_Mun;Data_Evento;Status;Tipo_Decreto;DH_total_danos_humanos_diretos\n",
            "2611606;10/01/2024;Reconhecido;SE;5\n",
            "2611606;11/01/2024;Registro com decreto nao publicado;SE;2\n",
            "2611606;12/01/2024;Não Reconhecido;ECP;1\n",
            "2611606;13/01/2024;Em Análise;;3\n",
            "2611606;14/01/2024;Homologado;Estado de Calamidade Pública;4\n",
        );
        let (rows, agg) = stream_parse_s2id_csv(&mut csv.as_bytes()).expect("s2id parse");
        assert_eq!(rows, 5);
        let st = agg.get(&(String::from("2611606"), 2024)).expect("2024");
        assert_eq!(st.registros, 5);
        assert_eq!(st.reconhecidos, 2);
        assert_eq!(st.nao_reconhecidos, 1);
        assert_eq!(st.em_analise, 1);
        assert!(st.has_decree_type_col);
        assert_eq!(st.decretos_se, 1);
        assert_eq!(st.decretos_ecp, 1);
    }

    #[test]
    fn parses_munic_recursos_humanos_2023_and_2024_separating_direta_and_indireta() {
        let mut s24 = BTreeMap::new();
        s24.insert(
            String::from("Recursos humanos"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("MREH011"),
                    String::from("MREH012"),
                    String::from("MREH013"),
                    String::from("MREH015"),
                    String::from("MREH016"),
                    String::from("MREH02"),
                    String::from("MREH031"),
                    String::from("MREH032"),
                    String::from("MREH033"),
                    String::from("MREH035"),
                    String::from("MREH036"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("700"),
                    String::from("50"),
                    String::from("150"),
                    String::from("100"),
                    String::from("1000"),
                    String::from("Sim"),
                    String::from("20"),
                    String::from("10"),
                    String::from("5"),
                    String::from("0"),
                    String::from("35"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("500"),
                    String::from("0"),
                    String::from("100"),
                    String::from("100"),
                    String::from("700"),
                    String::from("Não"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                ],
            ],
        );
        let pts24 = parse_munic_recursos_humanos(&s24, 2024, IBGE_MUNIC_2024_URL);
        let get = |ibge: &str, key: &str| -> Option<f64> {
            pts24
                .iter()
                .find(|p| p.ibge7 == ibge && p.metric_key == key)
                .map(|p| p.value)
        };
        assert_eq!(get("2611606", "munic_rh_direta_estatutarios"), Some(700.0));
        assert_eq!(get("2611606", "munic_rh_direta_total"), Some(1000.0));
        assert_eq!(get("2611606", "munic_rh_direta_precarios_pct"), Some(25.0));
        assert_eq!(get("2611606", "munic_rh_indireta_total"), Some(35.0));
        assert_eq!(get("2609600", "munic_rh_indireta_total"), None);
    }
}
