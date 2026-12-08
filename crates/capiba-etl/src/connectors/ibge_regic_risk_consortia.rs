#![forbid(unsafe_code)]

//! IBGE Regional Hierarchy, Risk Management, and Intermunicipal Consortia connectors
//! (Zero-PII, strictly outside `s_vital_ppm`, `s_epi_ppm`, and `s_gov_ppm`):
//! 1. IBGE `MUNIC 2020`: Disaster Risk Management & COMPDEC civil defense structures.
//! 2. IBGE `MUNIC 2019`: Interinstitutional Articulation & Public Consortia.
//! 3. IBGE `REGIC 2018`: Urban Hierarchy & Healthcare Centrality structural anchor.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};

use capiba_core::capital::evaluate_consortium_hub_capture;
use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::regional_repo::{
    MESH_KIND_MUNIC_CONSORTIA, MESH_KIND_RM_RIDE, RegionalMeshSeed, TerritoryFlowInput,
    TerritoryFlowKind, TransversalMeshGroupSeed, seed_transversal_mesh_db,
    upsert_territory_flows_db,
};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::digits_only;
use crate::common::hash::{hash_multiple_files, sha256_file};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::neighborhood_match::slugify;
use crate::common::xlsx::{read_xlsx_named_sheets_from_path, stream_xlsx_first_sheet_rows};

pub const IBGE_MUNIC_2020_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2020/Base_de_Dados/Base_MUNIC_2020.xlsx";
pub const IBGE_MUNIC_2019_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2019/Base_de_Dados/Base_MUNIC_2019_20210817.xlsx";
pub const REGIC_2018_MUN_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/divisao_regional/regioes_de_influencia_das_cidades/Regioes_de_influencia_das_cidades_2018_Resultados_definitivos/base_tabular/REGIC2018_Municipios_Hierarquia_e_regiao.xlsx";
pub const REGIC_2018_CIDADES_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/divisao_regional/regioes_de_influencia_das_cidades/Regioes_de_influencia_das_cidades_2018_Resultados_definitivos/base_tabular/REGIC2018_Cidades_v2.xlsx";

const SRC_RISK_CODE: &str = "ibge_munic_2020_risk_management";
const SRC_RISK_NAME: &str = "IBGE MUNIC 2020 — Gestão de Riscos e Defesa Civil (COMPDEC)";

const SRC_CONSORTIA_CODE: &str = "ibge_munic_2019_consortia";
const SRC_CONSORTIA_NAME: &str =
    "IBGE MUNIC 2019 — Articulação Interinstitucional e Consórcios Públicos";

const SRC_REGIC_CODE: &str = "ibge_regic_2018";
const SRC_REGIC_NAME: &str =
    "IBGE REGIC 2018 — Regiões de Influência das Cidades e Centralidade de Saúde";

use crate::connectors::axis_c_common::INDICATOR_UPSERT_NONPROVISIONAL_SQL as INDICATOR_UPSERT_SQL;

const MUNIC_2020_RISK_COLS: &[(&str, &str)] = &[
    ("MGRD212", "munic_grd_compdec_exists"),
    ("MGRD213", "munic_grd_nudec_exists"),
    ("MGRD177", "munic_grd_plano_reducao_riscos"),
    ("MGRD181", "munic_grd_mapeamento_enchentes"),
    ("MGRD184", "munic_grd_plano_contingencia_enchentes"),
    ("MGRD186", "munic_grd_alerta_antecipado_enchentes"),
    ("MGRD201", "munic_grd_mapeamento_escorregamentos"),
    ("MGRD204", "munic_grd_plano_contingencia_escorregamentos"),
    ("MGRD206", "munic_grd_alerta_antecipado_escorregamentos"),
    ("MGRD05", "munic_grd_plano_contingencia_seca"),
    ("MGRD2213", "munic_grd_alerta_antecipado_compdec"),
    ("MGRD225", "munic_grd_recursos_loa_defesa_civil"),
];

const MUNIC_2019_CONSORTIA_PAIRS: &[(&str, &str, &str)] = &[
    ("MART01", "MART011", "munic_consorcio_educacao_intermun"),
    ("MART02", "MART021", "munic_consorcio_saude_intermun"),
    ("MART03", "MART031", "munic_consorcio_assistencia_intermun"),
    ("MART07", "MART071", "munic_consorcio_meio_ambiente_intermun"),
    ("MART08", "MART081", "munic_consorcio_transporte_intermun"),
    ("MART10", "MART101", "munic_consorcio_saneamento_intermun"),
    ("MART11", "MART111", "munic_consorcio_aguas_intermun"),
    ("MART12", "MART121", "munic_consorcio_residuos_intermun"),
];

/// Per-module ingestion summary for IBGE regional, risk, and consortia sources.
#[derive(Debug, Clone, Serialize)]
pub struct RegionalModuleReport {
    pub source_code: String,
    pub status: String,
    pub payload_sha256: Option<String>,
    pub municipalities_ingested: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
}

/// Overall report emitted by [`sync_ibge_regic_risk_consortia_db`].
#[derive(Debug, Clone, Serialize)]
pub struct IbgeRegicRiskConsortiaSyncReport {
    pub status: String,
    pub modules: Vec<RegionalModuleReport>,
    pub total_indicators_upserted: usize,
}

struct FlagModuleSpec<'a> {
    source_code: &'static str,
    source_name: &'static str,
    axis_code: &'static str,
    reference_year: i64,
    source_url: &'static str,
    sha256: &'a str,
    detail_ok: &'static str,
    detail_missing: &'static str,
}

fn parse_munic_binary_flag(raw: &str) -> Option<f64> {
    match normalize_pt_ascii(raw).as_str() {
        "sim" => Some(1.0),
        "nao" => Some(0.0),
        _ => None,
    }
}

fn parse_consortium_pair(main_raw: &str, intermunicipal_raw: &str) -> Option<f64> {
    let main_norm = normalize_pt_ascii(main_raw);
    let sub_norm = normalize_pt_ascii(intermunicipal_raw);
    match main_norm.as_str() {
        "nao" => Some(0.0),
        "sim" => match sub_norm.as_str() {
            "sim" => Some(1.0),
            "nao" => Some(0.0),
            _ => None,
        },
        _ => None,
    }
}

fn parse_float_cell(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "-"
        || trimmed == ".."
        || trimmed == "..."
        || trimmed.eq_ignore_ascii_case("x")
    {
        return None;
    }
    let normalized = if trimmed.contains(',') && !trimmed.contains('.') {
        trimmed.replace(',', ".")
    } else {
        trimmed.to_owned()
    };
    normalized.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn regic_hierarchy_group(hierarchy_code: &str) -> Option<f64> {
    match hierarchy_code.trim().to_ascii_uppercase().as_str() {
        "1A" | "1B" | "1C" => Some(1.0),
        "2A" | "2B" | "2C" => Some(2.0),
        "3A" | "3B" => Some(3.0),
        "4A" | "4B" => Some(4.0),
        "5" => Some(5.0),
        _ => None,
    }
}

fn regic_hierarchy_level(hierarchy_code: &str) -> Option<f64> {
    match hierarchy_code.trim().to_ascii_uppercase().as_str() {
        "1A" => Some(1.0),
        "1B" => Some(2.0),
        "1C" => Some(3.0),
        "2A" => Some(4.0),
        "2B" => Some(5.0),
        "2C" => Some(6.0),
        "3A" => Some(7.0),
        "3B" => Some(8.0),
        "4A" => Some(9.0),
        "4B" => Some(10.0),
        "5" => Some(11.0),
        _ => None,
    }
}

/// Parses individual disaster risk management and COMPDEC binary flags from IBGE MUNIC 2020.
pub(crate) fn parse_munic_2020_risk_management(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
) -> BTreeMap<String, Vec<(&'static str, f64)>> {
    let Some(rows) = sheets.get("Gestão de riscos").or_else(|| {
        sheets
            .iter()
            .find(|(k, _)| normalize_pt_ascii(k) == "gestao de riscos")
            .map(|(_, v)| v)
    }) else {
        return BTreeMap::new();
    };
    let Some((header_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (v.trim().to_ascii_uppercase(), c))
            .collect();
        map.get("CODMUN").copied().map(|_| (idx, map))
    }) else {
        return BTreeMap::new();
    };
    let Some(&code_col) = headers.get("CODMUN") else {
        return BTreeMap::new();
    };
    let mapped_cols: Vec<(usize, &'static str)> = MUNIC_2020_RISK_COLS
        .iter()
        .filter_map(|&(col, key)| headers.get(col).copied().map(|idx| (idx, key)))
        .collect();

    let mut out: BTreeMap<String, Vec<(&'static str, f64)>> = BTreeMap::new();
    for row in rows.iter().skip(header_idx + 1) {
        let municipality_code = digits_only(row.get(code_col).map(String::as_str).unwrap_or(""));
        if municipality_code.len() != 7 {
            continue;
        }
        let mut points = Vec::new();
        for &(col_i, key) in &mapped_cols {
            if let Some(raw) = row.get(col_i)
                && let Some(val) = parse_munic_binary_flag(raw)
            {
                points.push((key, val));
            }
        }
        if !points.is_empty() {
            out.insert(municipality_code, points);
        }
    }
    out
}

/// Parses intermunicipal public consortium membership flags per sector from IBGE MUNIC 2019.
pub(crate) fn parse_munic_2019_consortia(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
) -> BTreeMap<String, Vec<(&'static str, f64)>> {
    let Some(rows) = sheets
        .get("Articulação interinstitucional")
        .or_else(|| {
            sheets
                .iter()
                .find(|(k, _)| normalize_pt_ascii(k) == "articulacao interinstitucional")
                .map(|(_, v)| v)
        })
    else {
        return BTreeMap::new();
    };
    let Some((header_idx, headers)) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (v.trim().to_ascii_uppercase(), c))
            .collect();
        map.get("CODMUN").copied().map(|_| (idx, map))
    }) else {
        return BTreeMap::new();
    };
    let Some(&code_col) = headers.get("CODMUN") else {
        return BTreeMap::new();
    };
    let mapped_pairs: Vec<(usize, usize, &'static str)> = MUNIC_2019_CONSORTIA_PAIRS
        .iter()
        .filter_map(|&(c_main, c_sub, key)| {
            Some((*headers.get(c_main)?, *headers.get(c_sub)?, key))
        })
        .collect();

    let mut out: BTreeMap<String, Vec<(&'static str, f64)>> = BTreeMap::new();
    for row in rows.iter().skip(header_idx + 1) {
        let municipality_code = digits_only(row.get(code_col).map(String::as_str).unwrap_or(""));
        if municipality_code.len() != 7 {
            continue;
        }
        let mut points = Vec::new();
        for &(main_col, sub_col, key) in &mapped_pairs {
            let main_raw = row.get(main_col).map(String::as_str).unwrap_or("");
            let sub_raw = row.get(sub_col).map(String::as_str).unwrap_or("");
            if let Some(val) = parse_consortium_pair(main_raw, sub_raw) {
                points.push((key, val));
            }
        }
        if !points.is_empty() {
            out.insert(municipality_code, points);
        }
    }
    out
}

/// Urban center attraction and health centrality variables from REGIC 2018 `Cidades_v2`.
#[derive(Debug, Default, Clone)]
pub(crate) struct RegicCityMetrics {
    pub general_attraction: Option<f64>,
    pub health_low_med_attraction: Option<f64>,
    pub health_high_attraction: Option<f64>,
    pub health_centrality_class: Option<f64>,
    pub health_complexity_class: Option<f64>,
}

/// Streams REGIC 2018 `Cidades_v2` first worksheet and indexes urban center health metrics by `COD_CIDADE`.
pub(crate) fn parse_regic_cities_reader<R: std::io::Read + std::io::Seek>(
    reader: R,
) -> StoreResult<BTreeMap<String, RegicCityMetrics>> {
    let mut headers: Option<HashMap<String, usize>> = None;
    let mut out = BTreeMap::new();

    stream_xlsx_first_sheet_rows(reader, |row| {
        if headers.is_none() {
            let map: HashMap<String, usize> = row
                .iter()
                .enumerate()
                .map(|(c, v)| (v.trim().to_ascii_uppercase(), c))
                .collect();
            if map.contains_key("COD_CIDADE") && map.contains_key("VAR56") {
                headers = Some(map);
            }
            return;
        }
        let Some(ref header_map) = headers else {
            return;
        };
        let Some(&city_col) = header_map.get("COD_CIDADE") else {
            return;
        };
        let city_code = digits_only(row.get(city_col).map(String::as_str).unwrap_or(""));
        if city_code.len() != 7 {
            return;
        }
        let get_float = |col: &str| -> Option<f64> {
            header_map
                .get(col)
                .and_then(|&i| row.get(i))
                .and_then(|s| parse_float_cell(s))
        };
        out.insert(
            city_code,
            RegicCityMetrics {
                general_attraction: get_float("VAR56"),
                health_low_med_attraction: get_float("VAR59"),
                health_high_attraction: get_float("VAR60"),
                health_centrality_class: get_float("VAR93"),
                health_complexity_class: get_float("VAR94"),
            },
        );
    })?;

    Ok(out)
}

#[derive(Debug, Clone)]
pub(crate) struct RegicMunicipalityMetric {
    pub metric_key: &'static str,
    pub value: f64,
    pub unit: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct RegicFlowRecord {
    pub origin_ibge7: String,
    pub destination_ibge7: String,
    pub general_attraction: Option<f64>,
    pub health_high_attraction: Option<f64>,
}

#[derive(Debug, Clone)]
pub(crate) struct RegicRmGroup {
    pub group_id: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub member_ibge7s: BTreeSet<String>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct RegicParsedDataset {
    pub metrics: BTreeMap<String, Vec<RegicMunicipalityMetric>>,
    pub rm_ride_groups: BTreeMap<String, RegicRmGroup>,
    pub flow_links: Vec<RegicFlowRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MunicConsortiaSyncReport {
    pub status: String,
    pub consortium_groups_seeded: usize,
    pub memberships_written: usize,
    pub hub_capture_computed: usize,
    pub consortium_flows_upserted: usize,
}

fn clean_regic_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let norm = normalize_pt_ascii(trimmed);
    if trimmed.is_empty()
        || matches!(trimmed, "-" | ".." | "..." | "0")
        || norm == "nao se aplica"
        || norm == "nao"
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Streams REGIC 2018 municipality hierarchy table and extracts metrics, RM/RIDE/Arranjo groups,
/// and inter-municipal hierarchy flow links (`codmun -> codcid`).
pub(crate) fn parse_regic_municipalities_full_reader<R: std::io::Read + std::io::Seek>(
    reader: R,
    cities: &BTreeMap<String, RegicCityMetrics>,
) -> StoreResult<RegicParsedDataset> {
    let mut headers: Option<HashMap<String, usize>> = None;
    let mut metrics: BTreeMap<String, Vec<RegicMunicipalityMetric>> = BTreeMap::new();
    let mut rm_ride_groups: BTreeMap<String, RegicRmGroup> = BTreeMap::new();
    let mut flow_links: Vec<RegicFlowRecord> = Vec::new();
    let mut pending_arranjo_by_codcid: Vec<(String, String)> = Vec::new();
    let mut arranjo_name_by_codcid: HashMap<String, (String, Option<String>)> = HashMap::new();

    stream_xlsx_first_sheet_rows(reader, |row| {
        if headers.is_none() {
            let map: HashMap<String, usize> = row
                .iter()
                .enumerate()
                .map(|(c, v)| (normalize_pt_ascii(v), c))
                .collect();
            if map.contains_key("codmun") && map.contains_key("codcid") {
                headers = Some(map);
            }
            return;
        }
        let Some(ref header_map) = headers else {
            return;
        };
        let Some(&mun_col) = header_map.get("codmun") else {
            return;
        };
        let municipality_code = digits_only(row.get(mun_col).map(String::as_str).unwrap_or(""));
        if municipality_code.len() != 7 {
            return;
        }

        let mut items = Vec::new();
        let mut is_arranjo_member = false;
        if let Some(&category_col) = header_map.get("categoria") {
            let category = row.get(category_col).map(String::as_str).unwrap_or("");
            if !category.trim().is_empty() {
                is_arranjo_member = normalize_pt_ascii(category).contains("arranjo");
                let flag = if is_arranjo_member { 1.0 } else { 0.0 };
                items.push(RegicMunicipalityMetric {
                    metric_key: "regic2018_arranjo_populacional_flag",
                    value: flag,
                    unit: "flag",
                });
            }
        }
        if let Some(&h3_col) = header_map.get("hierarquia 3") {
            let h3_code = row.get(h3_col).map(String::as_str).unwrap_or("");
            if let Some(group_val) = regic_hierarchy_group(h3_code) {
                items.push(RegicMunicipalityMetric {
                    metric_key: "regic2018_hierarquia_grupo",
                    value: group_val,
                    unit: "nivel_ordinal",
                });
            }
            if let Some(level_val) = regic_hierarchy_level(h3_code) {
                items.push(RegicMunicipalityMetric {
                    metric_key: "regic2018_hierarquia_nivel",
                    value: level_val,
                    unit: "nivel_ordinal",
                });
            }
        }

        let city_code_opt = header_map
            .get("codcid")
            .map(|&col| digits_only(row.get(col).map(String::as_str).unwrap_or("")))
            .filter(|c| c.len() == 7);

        if let Some(ref city_code) = city_code_opt {
            let city_opt = cities.get(city_code);
            if let Some(city) = city_opt {
                for (key, val_opt, unit) in [
                    ("regic2018_atracao_geral_idx", city.general_attraction, "indice"),
                    ("regic2018_saude_baixa_media_atracao_idx", city.health_low_med_attraction, "indice"),
                    ("regic2018_saude_alta_complexidade_atracao_idx", city.health_high_attraction, "indice"),
                    ("regic2018_saude_centralidade_classe", city.health_centrality_class, "classe_ordinal"),
                    ("regic2018_saude_complexidade_classe", city.health_complexity_class, "classe_ordinal"),
                ] {
                    if let Some(val) = val_opt {
                        items.push(RegicMunicipalityMetric {
                            metric_key: key,
                            value: val,
                            unit,
                        });
                    }
                }
            }
            if city_code != &municipality_code {
                flow_links.push(RegicFlowRecord {
                    origin_ibge7: municipality_code.clone(),
                    destination_ibge7: city_code.clone(),
                    general_attraction: city_opt.and_then(|c| c.general_attraction),
                    health_high_attraction: city_opt.and_then(|c| c.health_high_attraction),
                });
            }
        }

        // Extract RM / RIDE / Arranjo Populacional membership (`rm_ride` mesh)
        let rm_name = ["regiao metropolitana", "nome rm", "nome da rm", "rm", "ride", "arranjo populacional"]
            .iter()
            .find_map(|k| {
                header_map
                    .get(*k)
                    .and_then(|&idx| row.get(idx))
                    .and_then(|s| clean_regic_label(s))
            });
        let rm_code = ["cod_rm", "codigo rm", "cod arranjo", "cod_arranjo", "codigo arranjo"]
            .iter()
            .find_map(|k| {
                header_map
                    .get(*k)
                    .and_then(|&idx| row.get(idx))
                    .map(|s| digits_only(s))
                    .filter(|d| !d.is_empty() && d != "0")
            });

        if let Some(label) = rm_name {
            let gid = match rm_code.as_deref() {
                Some(code) => format!("rm-{code}"),
                None => format!("rm-{}", slugify(&label)),
            };
            if let Some(ref cid) = city_code_opt
                && cid == &municipality_code
            {
                arranjo_name_by_codcid.insert(cid.clone(), (gid.clone(), rm_code.clone()));
            }
            let entry = rm_ride_groups.entry(gid.clone()).or_insert_with(|| RegicRmGroup {
                group_id: gid,
                name: label,
                ibge_code: rm_code,
                member_ibge7s: BTreeSet::new(),
            });
            entry.member_ibge7s.insert(municipality_code.clone());
        } else if is_arranjo_member && let Some(cid) = city_code_opt {
            pending_arranjo_by_codcid.push((municipality_code.clone(), cid));
        }

        if !items.is_empty() {
            metrics.insert(municipality_code, items);
        }
    })?;

    for (mun_code, cid) in pending_arranjo_by_codcid {
        if let Some((gid, _)) = arranjo_name_by_codcid.get(&cid)
            && let Some(grp) = rm_ride_groups.get_mut(gid)
        {
            grp.member_ibge7s.insert(mun_code);
        }
    }

    Ok(RegicParsedDataset {
        metrics,
        rm_ride_groups,
        flow_links,
    })
}

/// Streams REGIC 2018 municipality hierarchy table and joins city-level health metrics by `codcid`.
#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn parse_regic_municipalities_reader<R: std::io::Read + std::io::Seek>(
    reader: R,
    cities: &BTreeMap<String, RegicCityMetrics>,
) -> StoreResult<BTreeMap<String, Vec<RegicMunicipalityMetric>>> {
    Ok(parse_regic_municipalities_full_reader(reader, cities)?.metrics)
}

fn load_municipality_map(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<HashMap<String, String>> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref parent_id) = norm_uf {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1 AND ibge_code IS NOT NULL",
            &[SqlParam::from(parent_id)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let tid = row.get_string(0).ok()?;
            let ibge = digits_only(&row.get_string(1).ok()?);
            (ibge.len() == 7).then_some((ibge, tid))
        })
        .collect())
}

fn persist_flag_module_db(
    db: &CivicSqlDb,
    municipality_by_ibge: &HashMap<String, String>,
    data: &BTreeMap<String, Vec<(&'static str, f64)>>,
    spec: &FlagModuleSpec<'_>,
) -> StoreResult<RegionalModuleReport> {
    let now = utc_now_iso();
    let ref_period = spec.reference_year.to_string();
    let mut ingested = 0_usize;
    let mut unavailable = 0_usize;
    let mut indicators = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in municipality_by_ibge {
            if let Some(items) = data.get(ibge)
                && !items.is_empty()
            {
                let mut local_count = 0_i64;
                for &(key, val) in items {
                    if let Some(scaled) = checked_scale_metric_x10000(val) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from("flag"),
                                SqlParam::Int(spec.reference_year),
                                SqlParam::from(spec.source_name),
                                SqlParam::from(spec.source_url),
                                SqlParam::from(&ref_period),
                                SqlParam::from(&now),
                            ],
                        )?;
                        local_count += 1;
                        indicators += 1;
                    }
                }
                ingested += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_count),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    spec.axis_code,
                    spec.source_code,
                    spec.source_name,
                    "ingested",
                    Some(spec.reference_year),
                    local_count,
                    Some(spec.source_url),
                    Some(spec.sha256),
                    spec.detail_ok,
                    &now,
                    &meta,
                )?;
            } else {
                unavailable += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    spec.axis_code,
                    spec.source_code,
                    spec.source_name,
                    "source_unavailable",
                    Some(spec.reference_year),
                    0,
                    Some(spec.source_url),
                    Some(spec.sha256),
                    spec.detail_missing,
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(RegionalModuleReport {
        source_code: String::from(spec.source_code),
        status: String::from(if ingested > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        payload_sha256: Some(spec.sha256.to_owned()),
        municipalities_ingested: ingested,
        municipalities_unavailable: unavailable,
        indicators_upserted: indicators,
    })
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn persist_regic_2018_db(
    db: &CivicSqlDb,
    municipality_by_ibge: &HashMap<String, String>,
    data: &BTreeMap<String, Vec<RegicMunicipalityMetric>>,
    sha256: &str,
) -> StoreResult<RegionalModuleReport> {
    let dataset = RegicParsedDataset {
        metrics: data.clone(),
        rm_ride_groups: BTreeMap::new(),
        flow_links: Vec::new(),
    };
    persist_regic_2018_full_db(db, municipality_by_ibge, &dataset, sha256)
}

/// Persiste métricas REGIC 2018, fluxos direcionados em `territory_flows` (`flow_kind = 'regic_2018'`)
/// e malha transversal `rm_ride` (`seed_transversal_mesh_db`) sem dados sintéticos.
pub(crate) fn persist_regic_2018_full_db(
    db: &CivicSqlDb,
    municipality_by_ibge: &HashMap<String, String>,
    dataset: &RegicParsedDataset,
    sha256: &str,
) -> StoreResult<RegionalModuleReport> {
    let now = utc_now_iso();
    let mut ingested = 0_usize;
    let mut unavailable = 0_usize;
    let mut indicators = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in municipality_by_ibge {
            if let Some(items) = dataset.metrics.get(ibge)
                && !items.is_empty()
            {
                let mut local_count = 0_i64;
                for metric in items {
                    if let Some(scaled) = checked_scale_metric_x10000(metric.value) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(metric.metric_key),
                                SqlParam::Int(scaled),
                                SqlParam::from(metric.unit),
                                SqlParam::Int(2018),
                                SqlParam::from(SRC_REGIC_NAME),
                                SqlParam::from(REGIC_2018_MUN_URL),
                                SqlParam::from("2018"),
                                SqlParam::from(&now),
                            ],
                        )?;
                        local_count += 1;
                        indicators += 1;
                    }
                }
                ingested += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_count),
                    is_truncated: false,
                    reference_period: Some("2018"),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_REGIC_CODE,
                    SRC_REGIC_NAME,
                    "ingested",
                    Some(2018),
                    local_count,
                    Some(REGIC_2018_MUN_URL),
                    Some(sha256),
                    "IBGE REGIC 2018 static structural vintage: regional healthcare hub anchor for SIH/SUS origin-destination pairing (outside s_vital_ppm).",
                    &now,
                    &meta,
                )?;
            } else {
                unavailable += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some("2018"),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_REGIC_CODE,
                    SRC_REGIC_NAME,
                    "source_unavailable",
                    Some(2018),
                    0,
                    Some(REGIC_2018_MUN_URL),
                    Some(sha256),
                    "Municipality absent from REGIC 2018 reference file.",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    // Resolve também destinos inter-UFs quando aplicável para `territory_flows` e `rm_ride`.
    let all_muns = if dataset.flow_links.is_empty() && dataset.rm_ride_groups.is_empty() {
        HashMap::new()
    } else {
        load_municipality_map(db, None)?
    };
    let resolve_tid = |ibge7: &str| -> Option<&String> {
        municipality_by_ibge
            .get(ibge7)
            .or_else(|| all_muns.get(ibge7))
    };

    if !dataset.flow_links.is_empty() {
        let mut flow_inputs: Vec<TerritoryFlowInput> = Vec::new();
        let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
        for link in &dataset.flow_links {
            if !municipality_by_ibge.contains_key(&link.origin_ibge7) {
                continue;
            }
            let (Some(orig_tid), Some(dest_tid)) = (
                resolve_tid(&link.origin_ibge7),
                resolve_tid(&link.destination_ibge7),
            ) else {
                continue;
            };
            if orig_tid == dest_tid || !seen_pairs.insert((orig_tid.clone(), dest_tid.clone())) {
                continue;
            }
            let flow_value_x10000 = link
                .general_attraction
                .or(link.health_high_attraction)
                .and_then(checked_scale_metric_x10000)
                .unwrap_or(0);
            flow_inputs.push(TerritoryFlowInput {
                flow_kind: TerritoryFlowKind::Regic2018,
                origin_territory_id: orig_tid.clone(),
                destination_territory_id: dest_tid.clone(),
                reference_year: 2018,
                flow_count: 1,
                flow_value_x10000,
                flow_share_ppm: 1_000_000,
                policy_domain_code: link.health_high_attraction.map(|_| String::from("saude")),
                source_name: String::from(SRC_REGIC_NAME),
                metadata_json: Some(
                    serde_json::json!({
                        "origin_ibge7": link.origin_ibge7,
                        "destination_ibge7": link.destination_ibge7,
                        "payload_sha256": sha256,
                    })
                    .to_string(),
                ),
            });
        }
        if !flow_inputs.is_empty() {
            upsert_territory_flows_db(db, &flow_inputs)?;
        }
    }

    if !dataset.rm_ride_groups.is_empty() {
        let mut rm_groups: Vec<TransversalMeshGroupSeed> = Vec::new();
        for grp in dataset.rm_ride_groups.values() {
            let member_ids: Vec<String> = grp
                .member_ibge7s
                .iter()
                .filter_map(|ibge| resolve_tid(ibge).cloned())
                .collect();
            if member_ids.len() >= 2
                || (member_ids.len() == 1
                    && grp
                        .member_ibge7s
                        .iter()
                        .any(|ibge| municipality_by_ibge.contains_key(ibge)))
            {
                rm_groups.push(TransversalMeshGroupSeed {
                    group_id: grp.group_id.clone(),
                    name: grp.name.clone(),
                    ibge_code: grp.ibge_code.clone(),
                    member_municipality_ids: member_ids,
                });
            }
        }
        if !rm_groups.is_empty() {
            seed_transversal_mesh_db(
                db,
                &RegionalMeshSeed {
                    mesh_id: String::from("rm_ride"),
                    mesh_kind: String::from(MESH_KIND_RM_RIDE),
                    vintage_year: 2018,
                    valid_from: String::from("2018-01-01"),
                    valid_to: None,
                    is_exact_partition: false,
                    source_name: String::from(SRC_REGIC_NAME),
                },
                &rm_groups,
            )?;
        }
    }

    Ok(RegionalModuleReport {
        source_code: String::from(SRC_REGIC_CODE),
        status: String::from(if ingested > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        payload_sha256: Some(sha256.to_owned()),
        municipalities_ingested: ingested,
        municipalities_unavailable: unavailable,
        indicators_upserted: indicators,
    })
}

/// Constrói a malha transversal `munic_consortia` a partir de consórcios públicos reais
/// (`authority_units.unit_kind = 'public_consortium'`, `authority_territories`,
/// `contract_target_territories` e indicadores `munic_consorcio_*_intermun`) e calcula
/// `hub_capture_ratio_ppm` em aritmética `i128` sobre alocações `DeterministicKey`.
pub fn sync_munic_consortia_and_hub_capture_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    reference_year: i64,
) -> StoreResult<MunicConsortiaSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let mun_rows = db.query_rows(
        "SELECT id, parent_id, COALESCE(metadata_json, '{}')
         FROM territories WHERE level = 'municipality'",
        &[],
    )?;
    let mut mun_uf_map: HashMap<String, String> = HashMap::with_capacity(mun_rows.len());
    for r in mun_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let meta = r.get_string(2)?;
        let uf = serde_json::from_str::<serde_json::Value>(&meta)
            .ok()
            .and_then(|v| v.get("uf").and_then(serde_json::Value::as_str).map(str::to_ascii_uppercase))
            .or_else(|| {
                pid.as_deref()
                    .and_then(|p| p.strip_prefix("br-"))
                    .filter(|s| s.len() == 2)
                    .map(str::to_ascii_uppercase)
            })
            .or_else(|| {
                tid.strip_prefix("br-")
                    .and_then(|rest| rest.split('-').next())
                    .filter(|s| s.len() == 2)
                    .map(str::to_ascii_uppercase)
            })
            .unwrap_or_else(|| String::from("BR"));
        if norm_uf.as_deref().is_none_or(|want| want == uf) {
            mun_uf_map.insert(tid, uf);
        }
    }

    let mut groups_by_id: BTreeMap<String, (String, Option<String>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut auth_to_group_id: HashMap<String, String> = HashMap::new();

    // 1. Consórcios públicos reais cadastrados como `authority_units` (`unit_kind = 'public_consortium'`)
    let cons_auth_rows = db.query_rows(
        "SELECT id, name FROM authority_units WHERE unit_kind = 'public_consortium' AND active = 1 ORDER BY id ASC",
        &[],
    )?;
    for r in cons_auth_rows {
        let auth_id = r.get_string(0)?;
        let auth_name = r.get_string(1)?;
        let gid = if auth_id.starts_with("cons") || auth_id.starts_with("ter_cons_") {
            auth_id.clone()
        } else {
            format!("consortium-{}", slugify(&auth_id))
        };
        auth_to_group_id.insert(auth_id.clone(), gid.clone());

        let mut members: BTreeSet<String> = BTreeSet::new();
        for ar in db.query_rows(
            "SELECT DISTINCT at.territory_id
             FROM authority_territories at
             JOIN territories t ON t.id = at.territory_id
             WHERE at.authority_unit_id = ?1 AND t.level = 'municipality'",
            &[SqlParam::from(auth_id.as_str())],
        )? {
            let tid = ar.get_string(0)?;
            if mun_uf_map.contains_key(&tid) {
                members.insert(tid);
            }
        }
        for cr in db.query_rows(
            "SELECT DISTINCT COALESCE(ctt.territory_id, pc.territory_id) AS m_tid
             FROM public_contracts pc
             LEFT JOIN contract_target_territories ctt ON ctt.contract_id = pc.id
             JOIN territories t ON t.id = COALESCE(ctt.territory_id, pc.territory_id)
             WHERE pc.authority_unit_id = ?1 AND t.level = 'municipality'",
            &[SqlParam::from(auth_id.as_str())],
        )? {
            let tid = cr.get_string(0)?;
            if mun_uf_map.contains_key(&tid) {
                members.insert(tid);
            }
        }
        if !members.is_empty() {
            groups_by_id.insert(gid, (auth_name, None, members));
        }
    }

    // 2. Adesões reais IBGE MUNIC 2019 (`munic_consorcio_*_intermun == 1.0`) por (UF, setor)
    let munic_rows = db.query_rows(
        "SELECT ti.territory_id, ti.metric_key
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE t.level = 'municipality'
           AND ti.metric_key LIKE 'munic_consorcio_%_intermun'
           AND ti.metric_value_x10000 >= 10000",
        &[],
    )?;
    let mut by_uf_sector: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for r in munic_rows {
        let tid = r.get_string(0)?;
        let Some(uf) = mun_uf_map.get(&tid) else {
            continue;
        };
        let key = r.get_string(1)?;
        let sector = key
            .strip_prefix("munic_consorcio_")
            .and_then(|s| s.strip_suffix("_intermun"))
            .unwrap_or(&key)
            .to_owned();
        by_uf_sector
            .entry((uf.clone(), sector))
            .or_default()
            .insert(tid);
    }
    for ((uf, sector), members) in by_uf_sector {
        if members.len() < 2 {
            continue;
        }
        let gid = format!("cons-munic-{}-{}", uf.to_ascii_lowercase(), slugify(&sector));
        let name = format!("Consórcios Intermunicipais — {sector} ({uf})");
        groups_by_id
            .entry(gid)
            .or_insert_with(|| (name, None, members));
    }

    let group_seeds: Vec<TransversalMeshGroupSeed> = groups_by_id
        .iter()
        .map(|(gid, (name, ibge_code, members))| TransversalMeshGroupSeed {
            group_id: gid.clone(),
            name: name.clone(),
            ibge_code: ibge_code.clone(),
            member_municipality_ids: members.iter().cloned().collect(),
        })
        .collect();

    if group_seeds.is_empty() {
        return Ok(MunicConsortiaSyncReport {
            status: String::from("source_unavailable"),
            consortium_groups_seeded: 0,
            memberships_written: 0,
            hub_capture_computed: 0,
            consortium_flows_upserted: 0,
        });
    }

    let memberships_written = seed_transversal_mesh_db(
        db,
        &RegionalMeshSeed {
            mesh_id: String::from("munic_consortia"),
            mesh_kind: String::from(MESH_KIND_MUNIC_CONSORTIA),
            vintage_year: 2019,
            valid_from: String::from("2019-01-01"),
            valid_to: None,
            is_exact_partition: false,
            source_name: String::from(SRC_CONSORTIA_NAME),
        },
        &group_seeds,
    )?;

    // 3. Cálculo de `hub_capture_ratio_ppm` por consórcio estritamente sobre alocações contratuais reais (`DeterministicKey`)
    let mut allocs_by_group_member: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    let ctr_rows = db.query_rows(
        "SELECT pc.authority_unit_id,
                COALESCE(ctt.territory_id, pc.territory_id) AS target_tid,
                pc.initial_value_cents + pc.amendments_value_cents AS total_cents,
                COALESCE(ctt.allocation_share_ppm, 1000000) AS share_ppm
         FROM public_contracts pc
         JOIN contractors c ON c.id = pc.contractor_id
         JOIN authority_units au ON au.id = pc.authority_unit_id
         LEFT JOIN contract_target_territories ctt ON ctt.contract_id = pc.id
         WHERE au.unit_kind = 'public_consortium'
           AND length(replace(replace(replace(c.cnpj, '.', ''), '/', ''), '-', '')) = 14",
        &[],
    )?;
    for r in ctr_rows {
        let auth_id = r.get_string(0)?;
        let target_tid = r.get_string(1)?;
        let total_cents = r.get_i64(2)?.max(0);
        let share_ppm = r.get_i64(3)?.clamp(0, 1_000_000);
        let Some(gid) = auth_to_group_id.get(&auth_id) else {
            continue;
        };
        let alloc = i64::try_from(
            (i128::from(total_cents) * i128::from(share_ppm)) / 1_000_000_i128,
        )
        .unwrap_or(i64::MAX);
        if alloc <= 0 {
            continue;
        }
        let m_entry = allocs_by_group_member
            .entry(gid.clone())
            .or_default()
            .entry(target_tid)
            .or_insert(0);
        *m_entry = m_entry.saturating_add(alloc);
    }

    // Também soma arestas explícitas `DeterministicKey` em `fiscal_flow_edges` associadas ao consórcio
    let edge_rows = db.query_rows(
        "SELECT source_node_id, target_node_id, territory_id, weight_cents
         FROM fiscal_flow_edges
         WHERE edge_kind = 'DeterministicKey'
           AND weight_cents > 0
           AND territory_id IS NOT NULL",
        &[],
    )?;
    for r in edge_rows {
        let src_id = r.get_string(0)?;
        let tgt_id = r.get_string(1)?;
        let tid = r.get_string(2)?;
        let w = r.get_i64(3)?.max(0);
        let gid_opt = auth_to_group_id
            .get(&src_id)
            .or_else(|| auth_to_group_id.get(&tgt_id))
            .cloned()
            .or_else(|| groups_by_id.contains_key(&src_id).then_some(src_id))
            .or_else(|| groups_by_id.contains_key(&tgt_id).then_some(tgt_id));
        if let Some(gid) = gid_opt
            && !allocs_by_group_member.contains_key(&gid)
        {
            let m_entry = allocs_by_group_member
                .entry(gid)
                .or_default()
                .entry(tid)
                .or_insert(0);
            *m_entry = m_entry.saturating_add(w);
        }
    }

    let now = utc_now_iso();
    let ref_period = reference_year.to_string();
    let mut hub_capture_computed = 0_usize;
    let mut flow_inputs: Vec<TerritoryFlowInput> = Vec::new();

    db.in_transaction(|tx| {
        for (gid, (_name, _ibge, members)) in &groups_by_id {
            let Some(member_allocs) = allocs_by_group_member.get(gid) else {
                continue;
            };
            let mut full_allocs: Vec<(String, i64)> = members
                .iter()
                .map(|m| (m.clone(), member_allocs.get(m).copied().unwrap_or(0)))
                .collect();
            for (tid, amt) in member_allocs {
                if !members.contains(tid) {
                    full_allocs.push((tid.clone(), *amt));
                }
            }
            if full_allocs.len() < 2 {
                continue;
            }
            let raw_amounts: Vec<i64> = full_allocs.iter().map(|(_, v)| *v).collect();
            let Some(summary) = evaluate_consortium_hub_capture(&raw_amounts) else {
                continue;
            };
            let Some((hub_tid, _)) = full_allocs
                .iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            else {
                continue;
            };

            let metric_x10k = summary.hub_capture_ratio_ppm.saturating_mul(10_000);
            for target_tid in [gid.as_str(), hub_tid.as_str()] {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(target_tid),
                        SqlParam::from("consortium_hub_capture_ratio_ppm"),
                        SqlParam::Int(metric_x10k),
                        SqlParam::from("ppm"),
                        SqlParam::Int(reference_year),
                        SqlParam::from("Capiba — Concentração de Polo em Consórcio Público (munic_consortia)"),
                        SqlParam::from(IBGE_MUNIC_2019_URL),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
            }
            hub_capture_computed += 1;

            for (m_tid, m_alloc) in &full_allocs {
                if m_tid == hub_tid {
                    continue;
                }
                let share_ppm = if summary.consortium_total_cents > 0 {
                    i64::try_from(
                        (i128::from(*m_alloc) * 1_000_000_i128)
                            / i128::from(summary.consortium_total_cents),
                    )
                    .unwrap_or(0)
                    .clamp(0, 1_000_000)
                } else {
                    0
                };
                flow_inputs.push(TerritoryFlowInput {
                    flow_kind: TerritoryFlowKind::ConsortiumHub,
                    origin_territory_id: m_tid.clone(),
                    destination_territory_id: hub_tid.clone(),
                    reference_year,
                    flow_count: 1,
                    flow_value_x10000: m_alloc.saturating_mul(100),
                    flow_share_ppm: share_ppm,
                    policy_domain_code: None,
                    source_name: String::from(SRC_CONSORTIA_NAME),
                    metadata_json: Some(
                        serde_json::json!({
                            "consortium_group_id": gid,
                            "hub_capture_ratio_ppm": summary.hub_capture_ratio_ppm,
                            "hub_capture_alert": summary.hub_capture_alert,
                        })
                        .to_string(),
                    ),
                });
            }
        }
        Ok(())
    })?;

    let consortium_flows_upserted = if flow_inputs.is_empty() {
        0
    } else {
        upsert_territory_flows_db(db, &flow_inputs)?
    };

    Ok(MunicConsortiaSyncReport {
        status: String::from("ingested"),
        consortium_groups_seeded: group_seeds.len(),
        memberships_written,
        hub_capture_computed,
        consortium_flows_upserted,
    })
}

async fn ensure_cached_file(
    client: &reqwest::Client,
    dest: &Path,
    url: &str,
    online: bool,
) -> StoreResult<Option<PathBuf>> {
    if dest.is_file() && dest.metadata().is_ok_and(|m| m.len() > 0) {
        return Ok(Some(dest.to_path_buf()));
    }
    if !online {
        return Ok(None);
    }
    match stream_download_to_cache(client, &[url], dest).await {
        Ok(_) => Ok(Some(dest.to_path_buf())),
        Err(_) => Ok(None),
    }
}

/// Downloads (when online) and ingests IBGE MUNIC 2020 risk management, MUNIC 2019 consortia, and REGIC 2018.
pub async fn sync_ibge_regic_risk_consortia_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeRegicRiskConsortiaSyncReport> {
    sync_ibge_regic_risk_consortia_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, online)
        .await
}

pub(crate) async fn sync_ibge_regic_risk_consortia_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeRegicRiskConsortiaSyncReport> {
    db.init_schema()?;
    let municipality_by_ibge = load_municipality_map(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_dir, "ibge_regic_risk_consortia");
    std::fs::create_dir_all(&cache_dir).map_err(|e| {
        StoreError::BadRequest(format!("Failed to create IBGE cache directory: {e}"))
    })?;

    let client = build_http_client(120)
        .map_err(|e| StoreError::BadRequest(format!("Failed to build IBGE HTTP client: {e}")))?;

    let mut modules = Vec::new();
    let mut total_indicators = 0_usize;

    if let Some(path_2020) = ensure_cached_file(
        &client,
        &cache_dir.join("Base_MUNIC_2020.xlsx"),
        IBGE_MUNIC_2020_URL,
        online,
    )
    .await?
    {
        let sheets = read_xlsx_named_sheets_from_path(&path_2020, &["Gestão de riscos"])?;
        let data = parse_munic_2020_risk_management(&sheets);
        let sha = sha256_file(&path_2020)?;
        let spec = FlagModuleSpec {
            source_code: SRC_RISK_CODE,
            source_name: SRC_RISK_NAME,
            axis_code: "E",
            reference_year: 2020,
            source_url: IBGE_MUNIC_2020_URL,
            sha256: &sha,
            detail_ok: "Municipal self-report IBGE MUNIC 2020 risk/COMPDEC flags (for FdeState::Both audit vs S2iD; no Stevens averaging).",
            detail_missing: "IBGE MUNIC 2020 risk management response unavailable or refused.",
        };
        let report = persist_flag_module_db(db, &municipality_by_ibge, &data, &spec)?;
        total_indicators += report.indicators_upserted;
        modules.push(report);
    }

    if let Some(path_2019) = ensure_cached_file(
        &client,
        &cache_dir.join("Base_MUNIC_2019_20210817.xlsx"),
        IBGE_MUNIC_2019_URL,
        online,
    )
    .await?
    {
        let sheets =
            read_xlsx_named_sheets_from_path(&path_2019, &["Articulação interinstitucional"])?;
        let data = parse_munic_2019_consortia(&sheets);
        let sha = sha256_file(&path_2019)?;
        let spec = FlagModuleSpec {
            source_code: SRC_CONSORTIA_CODE,
            source_name: SRC_CONSORTIA_NAME,
            axis_code: "A",
            reference_year: 2019,
            source_url: IBGE_MUNIC_2019_URL,
            sha256: &sha,
            detail_ok: "IBGE MUNIC 2019 intermunicipal public consortia per policy sector (prohibited to sum municipalities for state consortium counts).",
            detail_missing: "IBGE MUNIC 2019 consortia response unavailable or refused.",
        };
        let report = persist_flag_module_db(db, &municipality_by_ibge, &data, &spec)?;
        total_indicators += report.indicators_upserted;
        modules.push(report);
        let _ = sync_munic_consortia_and_hub_capture_db(db, uf_filter, 2019)?;
    }

    let regic_mun_opt = ensure_cached_file(
        &client,
        &cache_dir.join("REGIC2018_Municipios_Hierarquia_e_regiao.xlsx"),
        REGIC_2018_MUN_URL,
        online,
    )
    .await?;
    let regic_city_opt = ensure_cached_file(
        &client,
        &cache_dir.join("REGIC2018_Cidades_v2.xlsx"),
        REGIC_2018_CIDADES_URL,
        online,
    )
    .await?;
    if let (Some(mun_path), Some(city_path)) = (regic_mun_opt, regic_city_opt) {
        let city_file = File::open(&city_path).map_err(|e| {
            StoreError::BadRequest(format!("Failed to open {}: {e}", city_path.display()))
        })?;
        let cities = parse_regic_cities_reader(city_file)?;
        let mun_file = File::open(&mun_path).map_err(|e| {
            StoreError::BadRequest(format!("Failed to open {}: {e}", mun_path.display()))
        })?;
        let mun_dataset = parse_regic_municipalities_full_reader(mun_file, &cities)?;
        let sha = hash_multiple_files(&[mun_path, city_path])?;
        let report = persist_regic_2018_full_db(db, &municipality_by_ibge, &mun_dataset, &sha)?;
        total_indicators += report.indicators_upserted;
        modules.push(report);
    }

    Ok(IbgeRegicRiskConsortiaSyncReport {
        status: String::from(if total_indicators > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        modules,
        total_indicators_upserted: total_indicators,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use std::io::{Cursor, Write};

    fn seed_recife_olinda() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("in-memory db");
        init_schema(&conn).expect("schema init");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'PE', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    fn build_minimal_xlsx(headers: &[&str], rows: &[Vec<&str>]) -> Vec<u8> {
        let col_name = |idx: usize| -> String {
            let mut n = idx + 1;
            let mut s = String::new();
            while n > 0 {
                let rem = (n - 1) % 26;
                s.insert(0, (b'A' + rem as u8) as char);
                n = (n - 1) / 26;
            }
            s
        };
        let mut sheet_rows = String::new();
        for (r_idx, row) in std::iter::once(headers.to_vec())
            .chain(rows.iter().cloned())
            .enumerate()
        {
            let rn = r_idx + 1;
            sheet_rows.push_str(&format!("<row r=\"{rn}\">"));
            for (c_idx, val) in row.iter().enumerate() {
                if val.is_empty() {
                    continue;
                }
                let cell_ref = format!("{}{}", col_name(c_idx), rn);
                sheet_rows.push_str(&format!(
                    "<c r=\"{cell_ref}\" t=\"inlineStr\"><is><t>{val}</t></is></c>"
                ));
            }
            sheet_rows.push_str("</row>");
        }
        let sheet_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{sheet_rows}</sheetData></worksheet>"
        );
        let wb_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>";
        let rels_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>";
        let ct_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/></Types>";
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in [
                ("[Content_Types].xml", ct_xml),
                ("xl/workbook.xml", wb_xml),
                ("xl/_rels/workbook.xml.rels", rels_xml),
                ("xl/worksheets/sheet1.xml", sheet_xml.as_str()),
            ] {
                zw.start_file(name, opts).unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn parses_munic_risk_consortia_and_regic_2018_cleanly() {
        let mut risk_sheets = BTreeMap::new();
        risk_sheets.insert(
            String::from("Gestão de riscos"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("MGRD212"),
                    String::from("MGRD184"),
                    String::from("MGRD05"),
                    String::from("MGRD225"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("Sim"),
                    String::from("Não"),
                    String::from("Não sabe"),
                    String::from("Recusa"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("Não"),
                    String::from("Não"),
                    String::from("Sim"),
                    String::from("-"),
                ],
            ],
        );
        let risk = parse_munic_2020_risk_management(&risk_sheets);
        let recife_risk = &risk["2611606"];
        assert!(recife_risk.contains(&("munic_grd_compdec_exists", 1.0)));
        assert!(recife_risk.contains(&("munic_grd_plano_contingencia_enchentes", 0.0)));
        assert!(
            !recife_risk
                .iter()
                .any(|(k, _)| *k == "munic_grd_plano_contingencia_seca")
        );
        assert!(
            !recife_risk
                .iter()
                .any(|(k, _)| *k == "munic_grd_recursos_loa_defesa_civil")
        );

        let mut consortia_sheets = BTreeMap::new();
        consortia_sheets.insert(
            String::from("Articulação interinstitucional"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("MART01"),
                    String::from("MART011"),
                    String::from("MART02"),
                    String::from("MART021"),
                    String::from("MART12"),
                    String::from("MART121"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("Não"),
                    String::from("-"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Não"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("Recusa"),
                    String::from("Recusa"),
                    String::from("Sim"),
                    String::from("Não informou"),
                    String::from("Não"),
                    String::from("-"),
                ],
            ],
        );
        let consortia = parse_munic_2019_consortia(&consortia_sheets);
        assert!(consortia["2611606"].contains(&("munic_consorcio_educacao_intermun", 0.0)));
        assert!(consortia["2611606"].contains(&("munic_consorcio_saude_intermun", 1.0)));
        assert!(consortia["2611606"].contains(&("munic_consorcio_residuos_intermun", 0.0)));
        assert_eq!(
            consortia["2609600"],
            vec![("munic_consorcio_residuos_intermun", 0.0)]
        );

        let city_xlsx = build_minimal_xlsx(
            &["COD_CIDADE", "VAR56", "VAR59", "VAR60", "VAR93", "VAR94"],
            &[vec!["2611606", "2041623.39", "1296374.72", "3738409.03", "2", "1"]],
        );
        let cities = parse_regic_cities_reader(Cursor::new(city_xlsx)).unwrap();
        let mun_xlsx = build_minimal_xlsx(
            &["codmun", "Categoria", "Arranjo Populacional", "codcid", "Hierarquia 3"],
            &[
                vec!["2611606", "Integrante de Arranjo Populacional", "Recife/PE", "2611606", "1C"],
                vec!["2609600", "Integrante de Arranjo Populacional", "", "2611606", "1C"],
            ],
        );
        let regic = parse_regic_municipalities_reader(Cursor::new(mun_xlsx), &cities).unwrap();

        let db = seed_recife_olinda();
        let mun_map = load_municipality_map(&db, Some("PE")).unwrap();
        let r_risk = persist_flag_module_db(
            &db,
            &mun_map,
            &risk,
            &FlagModuleSpec {
                source_code: SRC_RISK_CODE,
                source_name: SRC_RISK_NAME,
                axis_code: "E",
                reference_year: 2020,
                source_url: IBGE_MUNIC_2020_URL,
                sha256: "s20",
                detail_ok: "ok",
                detail_missing: "missing",
            },
        )
        .unwrap();
        let r_cons = persist_flag_module_db(
            &db,
            &mun_map,
            &consortia,
            &FlagModuleSpec {
                source_code: SRC_CONSORTIA_CODE,
                source_name: SRC_CONSORTIA_NAME,
                axis_code: "A",
                reference_year: 2019,
                source_url: IBGE_MUNIC_2019_URL,
                sha256: "s19",
                detail_ok: "ok",
                detail_missing: "missing",
            },
        )
        .unwrap();
        let r_regic = persist_regic_2018_db(&db, &mun_map, &regic, "s18").unwrap();
        assert_eq!(r_risk.municipalities_ingested, 2);
        assert_eq!(r_cons.municipalities_ingested, 2);
        assert_eq!(r_regic.municipalities_ingested, 2);
        assert_eq!(r_regic.indicators_upserted, 16);

        let level_val: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-olinda' AND metric_key='regic2018_hierarquia_nivel' AND reference_year=2018",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(level_val, 30_000);
    }

    #[test]
    fn regic_persists_rm_ride_and_territory_flows_and_munic_consortia_computes_hub_capture_ppm() {
        let db = seed_recife_olinda();
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-jaboatao', 'br-pe', 'municipality', 'Jaboatão dos Guararapes', '2607901', ?1)",
                &[SqlParam::from(now.as_str())],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
                 VALUES ('saude', 'Saúde', '10', 1) ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
                 VALUES ('cons-rmr-saude', 'Consórcio RMR Saúde', 'executive', 'public_consortium', 'intermunicipal', 0, 15, 1, ?1)",
                &[SqlParam::from(now.as_str())],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                    ('cons-rmr-saude', 'br-pe-recife', 'primary'),
                    ('cons-rmr-saude', 'br-pe-olinda', 'primary'),
                    ('cons-rmr-saude', 'br-pe-jaboatao', 'primary')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, cnpj_root_8, legal_name, source_name, created_at)
                 VALUES ('ctr-cons-1', '11.222.333/0001-81', '11222333', 'Fornecedor Regional LTDA', 'PNCP', ?1)",
                &[SqlParam::from(now.as_str())],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                    object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                    start_date, status, source_name, updated_at
                 ) VALUES (
                    'ct-cons-rmr', '01/2025', 'ctr-cons-1', 'cons-rmr-saude', 'br-pe-recife', 'saude',
                    'Fornecimento consorciado regional', 1_000_000, 0, 500_000, '2025-02-01', 'active', 'PNCP', ?1
                 )",
                &[SqlParam::from(now.as_str())],
            )?;
            tx.execute(
                "INSERT INTO contract_target_territories (contract_id, territory_id, allocation_share_ppm, source_name, created_at) VALUES
                    ('ct-cons-rmr', 'br-pe-recife', 700000, 'PNCP', ?1),
                    ('ct-cons-rmr', 'br-pe-olinda', 200000, 'PNCP', ?1),
                    ('ct-cons-rmr', 'br-pe-jaboatao', 100000, 'PNCP', ?1)",
                &[SqlParam::from(now.as_str())],
            )?;
            Ok(())
        })
        .expect("seed consortium contracts");

        let mun_map = load_municipality_map(&db, Some("PE")).unwrap();
        let city_xlsx = build_minimal_xlsx(
            &["COD_CIDADE", "VAR56", "VAR59", "VAR60", "VAR93", "VAR94"],
            &[vec!["2611606", "2041623.39", "1296374.72", "3738409.03", "2", "1"]],
        );
        let cities = parse_regic_cities_reader(Cursor::new(city_xlsx)).unwrap();
        let mun_xlsx = build_minimal_xlsx(
            &["codmun", "Categoria", "Arranjo Populacional", "codcid", "Hierarquia 3"],
            &[
                vec!["2611606", "Integrante de Arranjo Populacional", "Recife/PE", "2611606", "1C"],
                vec!["2609600", "Integrante de Arranjo Populacional", "", "2611606", "1C"],
                vec!["2607901", "Integrante de Arranjo Populacional", "Recife/PE", "2611606", "1C"],
            ],
        );
        let dataset = parse_regic_municipalities_full_reader(Cursor::new(mun_xlsx), &cities).unwrap();
        assert_eq!(dataset.rm_ride_groups.len(), 1);
        assert_eq!(dataset.flow_links.len(), 2);

        let reg_rep = persist_regic_2018_full_db(&db, &mun_map, &dataset, "sha-regic-2018").unwrap();
        assert_eq!(reg_rep.municipalities_ingested, 3);

        // Verify rm_ride transversal mesh and REGIC2018 territory_flows
        let flows = capiba_store::regional_repo::list_territory_flows_db(
            &db,
            "br-pe-recife",
            Some(TerritoryFlowKind::Regic2018),
            Some(2018),
        )
        .unwrap();
        assert_eq!(flows.len(), 2);
        let rm_regions = capiba_store::regional_repo::list_regions_db(&db, None, Some("rm_ride")).unwrap();
        assert_eq!(rm_regions.len(), 1);
        assert_eq!(rm_regions[0].leaf_municipality_count, 3);

        // Verify munic_consortia transversal mesh + hub_capture_ratio_ppm (700_000 ppm on Recife hub!)
        let cons_rep = sync_munic_consortia_and_hub_capture_db(&db, Some("PE"), 2025).unwrap();
        assert_eq!(cons_rep.consortium_groups_seeded, 1);
        assert_eq!(cons_rep.hub_capture_computed, 1);
        assert_eq!(cons_rep.consortium_flows_upserted, 2);

        let hub_ratio_x10k: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'consortium_hub_capture_ratio_ppm'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(hub_ratio_x10k, 7_000_000_000); // 700_000 ppm * 10_000
    }
}
