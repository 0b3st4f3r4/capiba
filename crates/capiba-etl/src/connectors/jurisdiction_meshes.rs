#![forbid(unsafe_code)]

//! Fase 2 — Camadas de Jurisdição Classe (ii) em `authority_jurisdiction_meshes`
//! (Favelas/Comunidades Urbanas, 34 DSEIs/TIs, Quilombos, RESEX/RDS) e os 2 escalares
//! intraurbanos (`intra_mun_sanitation_gap_ppm`, `favela_sanitation_gap_ppm`) em aritmética `i128`.
//!
//! Zero dados sintéticos: opera exclusivamente sobre territórios, indicadores censitários
//! (IBGE 2022 Tabelas 9578/9718/9883, setores censitários/favelas) e registros oficiais
//! SESAI/FUNAI/INCRA/ICMBio.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::neighborhood_match::slugify;
use crate::connectors::axis_c_common::INDICATOR_UPSERT_NONPROVISIONAL_SQL as INDICATOR_UPSERT_SQL;

/// Definição oficial de um Distrito Sanitário Especial Indígena (SESAI / MS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DseiDef {
    pub code: &'static str,
    pub unit_id: &'static str,
    pub name: &'static str,
    pub ufs: &'static [&'static str],
}

/// Catálogo completo dos 34 Distritos Sanitários Especiais Indígenas (DSEI / SESAI / MS).
pub const OFFICIAL_34_DSEIS: [DseiDef; 34] = [
    DseiDef { code: "DSEI-ALSE", unit_id: "dsei-alagoas-sergipe", name: "DSEI Alagoas e Sergipe (SESAI/MS)", ufs: &["AL", "SE"] },
    DseiDef { code: "DSEI-ATM", unit_id: "dsei-altamira", name: "DSEI Altamira (SESAI/MS)", ufs: &["PA"] },
    DseiDef { code: "DSEI-ARJ", unit_id: "dsei-alto-rio-jurua", name: "DSEI Alto Rio Juruá (SESAI/MS)", ufs: &["AC"] },
    DseiDef { code: "DSEI-ARN", unit_id: "dsei-alto-rio-negro", name: "DSEI Alto Rio Negro (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-ARP", unit_id: "dsei-alto-rio-purus", name: "DSEI Alto Rio Purus (SESAI/MS)", ufs: &["AC", "AM"] },
    DseiDef { code: "DSEI-ARS", unit_id: "dsei-alto-rio-solimoes", name: "DSEI Alto Rio Solimões (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-AMP", unit_id: "dsei-amapa-norte-para", name: "DSEI Amapá e Norte do Pará (SESAI/MS)", ufs: &["AP", "PA"] },
    DseiDef { code: "DSEI-ARG", unit_id: "dsei-araguaia", name: "DSEI Araguaia (SESAI/MS)", ufs: &["GO", "MT", "TO"] },
    DseiDef { code: "DSEI-BAH", unit_id: "dsei-bahia", name: "DSEI Bahia (SESAI/MS)", ufs: &["BA"] },
    DseiDef { code: "DSEI-CEA", unit_id: "dsei-ceara", name: "DSEI Ceará (SESAI/MS)", ufs: &["CE"] },
    DseiDef { code: "DSEI-CUI", unit_id: "dsei-cuiaba", name: "DSEI Cuiabá (SESAI/MS)", ufs: &["MT"] },
    DseiDef { code: "DSEI-GUT", unit_id: "dsei-guama-tocantins", name: "DSEI Guamá-Tocantins (SESAI/MS)", ufs: &["PA", "MA"] },
    DseiDef { code: "DSEI-ISU", unit_id: "dsei-interior-sul", name: "DSEI Interior Sul (SESAI/MS)", ufs: &["PR", "SC", "RS", "SP"] },
    DseiDef { code: "DSEI-KMT", unit_id: "dsei-kaiapo-mato-grosso", name: "DSEI Kaiapó do Mato Grosso (SESAI/MS)", ufs: &["MT", "PA"] },
    DseiDef { code: "DSEI-KPA", unit_id: "dsei-kaiapo-para", name: "DSEI Kaiapó do Pará (SESAI/MS)", ufs: &["PA"] },
    DseiDef { code: "DSEI-LRR", unit_id: "dsei-leste-roraima", name: "DSEI Leste de Roraima (SESAI/MS)", ufs: &["RR"] },
    DseiDef { code: "DSEI-LIS", unit_id: "dsei-litoral-sul", name: "DSEI Litoral Sul (SESAI/MS)", ufs: &["PR", "RJ", "RS", "SC", "SP"] },
    DseiDef { code: "DSEI-MAO", unit_id: "dsei-manaus", name: "DSEI Manaus (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-MAR", unit_id: "dsei-maranhao", name: "DSEI Maranhão (SESAI/MS)", ufs: &["MA"] },
    DseiDef { code: "DSEI-MTS", unit_id: "dsei-mato-grosso-do-sul", name: "DSEI Mato Grosso do Sul (SESAI/MS)", ufs: &["MS"] },
    DseiDef { code: "DSEI-MRP", unit_id: "dsei-medio-rio-purus", name: "DSEI Médio Rio Purus (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-MRS", unit_id: "dsei-medio-rio-solimoes", name: "DSEI Médio Rio Solimões e Afluentes (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-MGES", unit_id: "dsei-minas-gerais-espirito-santo", name: "DSEI Minas Gerais e Espírito Santo (SESAI/MS)", ufs: &["MG", "ES"] },
    DseiDef { code: "DSEI-PIN", unit_id: "dsei-parintins", name: "DSEI Parintins (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-PER", unit_id: "dsei-pernambuco", name: "DSEI Pernambuco (SESAI/MS)", ufs: &["PE"] },
    DseiDef { code: "DSEI-PVH", unit_id: "dsei-porto-velho", name: "DSEI Porto Velho (SESAI/MS)", ufs: &["RO", "AM", "MT"] },
    DseiDef { code: "DSEI-POT", unit_id: "dsei-potiguara", name: "DSEI Potiguara (SESAI/MS)", ufs: &["PB"] },
    DseiDef { code: "DSEI-RTP", unit_id: "dsei-rio-tapajos", name: "DSEI Rio Tapajós (SESAI/MS)", ufs: &["PA"] },
    DseiDef { code: "DSEI-TOC", unit_id: "dsei-tocantins", name: "DSEI Tocantins (SESAI/MS)", ufs: &["TO"] },
    DseiDef { code: "DSEI-VJV", unit_id: "dsei-vale-do-javari", name: "DSEI Vale do Javari (SESAI/MS)", ufs: &["AM"] },
    DseiDef { code: "DSEI-VLH", unit_id: "dsei-vilhena", name: "DSEI Vilhena (SESAI/MS)", ufs: &["RO", "MT"] },
    DseiDef { code: "DSEI-XAV", unit_id: "dsei-xavante", name: "DSEI Xavante (SESAI/MS)", ufs: &["MT"] },
    DseiDef { code: "DSEI-XIN", unit_id: "dsei-xingu", name: "DSEI Xingu (SESAI/MS)", ufs: &["MT"] },
    DseiDef { code: "DSEI-YAN", unit_id: "dsei-yanomami", name: "DSEI Yanomami (SESAI/MS)", ufs: &["RR", "AM"] },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassIiMeshInput {
    pub mesh_kind: String,
    pub mesh_code: String,
    pub mesh_name: String,
    pub territory_id: String,
    pub dsei_code: Option<String>,
    pub excludes_municipal_prefecture: bool,
    pub source_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClassIiSyncReport {
    pub status: String,
    pub dsei_units_seeded: usize,
    pub meshes_upserted: usize,
    pub favela_meshes: usize,
    pub dsei_ti_meshes: usize,
    pub quilombo_meshes: usize,
    pub resex_rds_meshes: usize,
    pub intra_mun_gaps_upserted: usize,
    pub favela_gaps_upserted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntraurbanSanitationSyncReport {
    pub municipalities_evaluated: usize,
    pub intra_mun_gaps_upserted: usize,
    pub favela_gaps_upserted: usize,
}

/// Resolve os DSEIs oficiais a partir de código/nome explícito ou UF (suportando múltiplos DSEIs por UF).
pub fn resolve_official_dsei(dsei_hint: Option<&str>, uf_opt: Option<&str>) -> Vec<&'static DseiDef> {
    if let Some(hint) = dsei_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let hint_norm = normalize_pt_ascii(hint);
        let hint_up = hint.to_ascii_uppercase();
        let hint_low = hint.to_ascii_lowercase();
        if let Some(found) = OFFICIAL_34_DSEIS.iter().find(|d| {
            d.code == hint_up
                || d.unit_id == hint_low
                || normalize_pt_ascii(d.name).contains(&hint_norm)
        }) {
            return vec![found];
        }
    }
    if let Some(uf) = uf_opt.map(str::trim).filter(|s| s.len() == 2) {
        let uf_up = uf.to_ascii_uppercase();
        let matches: Vec<&'static DseiDef> = OFFICIAL_34_DSEIS
            .iter()
            .filter(|d| d.ufs.contains(&uf_up.as_str()))
            .collect();
        if !matches.is_empty() {
            return matches;
        }
    }
    Vec::new()
}

/// Garante o cadastro das âncoras federais e dos 34 DSEIs oficiais em `authority_units`.
pub fn seed_class_ii_federal_authorities_db(db: &CivicSqlDb) -> StoreResult<usize> {
    db.init_schema()?;
    let now = utc_now_iso();
    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br' LIMIT 1", &[])?
        .is_some();
    let state_rows = db.query_rows(
        "SELECT id FROM territories WHERE level = 'state'",
        &[],
    )?;
    let existing_states: BTreeSet<String> = state_rows
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();

    struct AnchorAuthoritySeed {
        id: &'static str,
        parent_id: Option<&'static str>,
        name: &'static str,
        unit_kind: &'static str,
        scope_level: &'static str,
        domain_code: Option<&'static str>,
        channels_json: &'static str,
    }

    db.in_transaction(|tx| {
        let anchors: &[AnchorAuthoritySeed] = &[
            AnchorAuthoritySeed {
                id: "sesai-br",
                parent_id: None,
                name: "Secretaria de Saúde Indígena (SESAI / Ministério da Saúde)",
                unit_kind: "secretariat_or_ministry",
                scope_level: "federal",
                domain_code: Some("saude"),
                channels_json: "{\"portal\":\"https://www.gov.br/saude/pt-br/composicao/sesai\"}",
            },
            AnchorAuthoritySeed {
                id: "funai-br",
                parent_id: None,
                name: "Fundação Nacional dos Povos Indígenas (FUNAI)",
                unit_kind: "regional_sector_office",
                scope_level: "federal",
                domain_code: None,
                channels_json: "{\"portal\":\"https://www.gov.br/funai/\"}",
            },
            AnchorAuthoritySeed {
                id: "icmbio-br",
                parent_id: None,
                name: "Instituto Chico Mendes de Conservação da Biodiversidade (ICMBio)",
                unit_kind: "regional_sector_office",
                scope_level: "federal",
                domain_code: Some("meio_ambiente_defesa_civil"),
                channels_json: "{\"portal\":\"https://www.gov.br/icmbio/\"}",
            },
            AnchorAuthoritySeed {
                id: "incra-palmares-br",
                parent_id: None,
                name: "INCRA / Fundação Cultural Palmares (Territórios Quilombolas)",
                unit_kind: "development_or_foment_entity",
                scope_level: "federal",
                domain_code: None,
                channels_json: "{\"portal\":\"https://www.gov.br/incra/\"}",
            },
        ];

        for a in anchors {
            let (uid, parent, name, kind, scope, dom, channels) = (
                a.id,
                a.parent_id,
                a.name,
                a.unit_kind,
                a.scope_level,
                a.domain_code,
                a.channels_json,
            );
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    official_channels_json, active, created_at
                 ) VALUES (?1, ?2, ?3, 'executive', ?4, ?5, 1, 15, ?6, ?7, 1, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    active = 1,
                    policy_domain_code = COALESCE(excluded.policy_domain_code, authority_units.policy_domain_code)",
                &[
                    SqlParam::from(uid),
                    SqlParam::from(parent),
                    SqlParam::from(name),
                    SqlParam::from(kind),
                    SqlParam::from(scope),
                    SqlParam::from(dom),
                    SqlParam::from(channels),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            if has_br {
                tx.execute(
                    "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                     VALUES (?1, 'br', 'primary') ON CONFLICT DO NOTHING",
                    &[SqlParam::from(uid)],
                )?;
            }
        }

        for dsei in OFFICIAL_34_DSEIS {
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    institution_taxonomy_code, official_channels_json, active, created_at
                 ) VALUES (?1, 'sesai-br', ?2, 'executive', 'regional_sector_office', 'regional_sectoral',
                           1, 15, 'saude', ?3,
                           '{\"portal\":\"https://www.gov.br/saude/pt-br/composicao/sesai\"}', 1, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    institution_taxonomy_code = excluded.institution_taxonomy_code,
                    active = 1",
                &[
                    SqlParam::from(dsei.unit_id),
                    SqlParam::from(dsei.name),
                    SqlParam::from(dsei.code),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            for uf in dsei.ufs {
                let st_tid = format!("br-{}", uf.to_ascii_lowercase());
                if existing_states.contains(&st_tid) {
                    tx.execute(
                        "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                         VALUES (?1, ?2, 'primary') ON CONFLICT DO NOTHING",
                        &[SqlParam::from(dsei.unit_id), SqlParam::from(st_tid.as_str())],
                    )?;
                }
            }
        }
        Ok(())
    })?;

    Ok(OFFICIAL_34_DSEIS.len())
}

/// Faz parsing de CSV oficial de camadas Classe (ii) (Favelas/FCU, DSEI/TI, Quilombos, RESEX/RDS).
pub fn parse_class_ii_jurisdiction_csv(
    raw_bytes: &[u8],
    default_mesh_kind: &str,
    source_name: &str,
    territory_by_ibge7: &HashMap<String, String>,
) -> Vec<ClassIiMeshInput> {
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
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_tid = find_col(&["territory_id", "id_territorio"]);
    let i_ibge = find_col(&["ibge7", "cod_ibge", "codigo_ibge", "cd_mun", "codmun"]);
    let i_kind = find_col(&["mesh_kind", "tipo_malha", "categoria"]);
    let i_code = find_col(&["mesh_code", "codigo", "co_dsei", "co_ti", "co_uc", "cd_fcu"]);
    let i_name = find_col(&[
        "mesh_name",
        "nome",
        "no_ti",
        "nm_ti",
        "no_dsei",
        "nm_quilombo",
        "nm_uc",
        "nm_fcu",
    ]);
    let i_dsei = find_col(&["dsei", "co_dsei", "no_dsei"]);

    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx: Option<usize>| -> Option<String> {
            idx.and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let tid_opt = get(i_tid).or_else(|| {
            get(i_ibge)
                .map(|s| digits_only(&s))
                .filter(|d| d.len() == 7)
                .and_then(|d| territory_by_ibge7.get(&d).cloned())
        });
        let Some(territory_id) = tid_opt else {
            continue;
        };
        let kind_raw = get(i_kind).unwrap_or_else(|| default_mesh_kind.to_owned());
        let kind_norm = normalize_pt_ascii(&kind_raw);
        let mesh_kind = if kind_norm.contains("dsei") {
            "dsei_sesai"
        } else if kind_norm.contains("indig") || kind_norm == "ti" {
            "terra_indigena"
        } else if kind_norm.contains("quilomb") {
            "quilombo"
        } else if kind_norm.contains("resex") || kind_norm.contains("rds") {
            "resex"
        } else {
            "favela_comunidade_urbana"
        };
        let mesh_name = get(i_name).unwrap_or_else(|| String::from(mesh_kind));
        let mesh_code = get(i_code).unwrap_or_else(|| slugify(&mesh_name));
        let dsei_code = get(i_dsei);
        let excludes_mun = matches!(mesh_kind, "dsei_sesai" | "terra_indigena")
            && (get(i_tid).is_some() || kind_norm.contains("ti"));
        out.push(ClassIiMeshInput {
            mesh_kind: String::from(mesh_kind),
            mesh_code,
            mesh_name,
            territory_id,
            dsei_code,
            excludes_municipal_prefecture: excludes_mun,
            source_name: source_name.to_owned(),
        });
    }
    out
}

fn is_favela_marker(name: &str, meta: &Value) -> bool {
    if meta.get("is_favela").and_then(Value::as_bool) == Some(true)
        || meta.get("favela_comunidade_urbana").and_then(Value::as_bool) == Some(true)
        || meta.get("fcu").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let norm = normalize_pt_ascii(name);
    norm.contains("favela")
        || norm.contains("comunidade urbana")
        || norm.contains("aglomerado subnormal")
}

fn is_ti_marker(name: &str, meta: &Value) -> bool {
    if meta.get("ti").and_then(Value::as_bool) == Some(true)
        || meta.get("terra_indigena").and_then(Value::as_bool) == Some(true)
        || meta.get("dsei_code").and_then(Value::as_str).is_some()
    {
        return true;
    }
    let norm = normalize_pt_ascii(name);
    norm.starts_with("ti ") || norm.contains("terra indigena")
}

fn is_quilombo_marker(name: &str, meta: &Value) -> bool {
    if meta.get("quilombo").and_then(Value::as_bool) == Some(true)
        || meta.get("territorio_quilombola").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let norm = normalize_pt_ascii(name);
    norm.contains("quilombo")
}

fn is_resex_rds_marker(name: &str, meta: &Value) -> bool {
    if meta.get("resex").and_then(Value::as_bool) == Some(true)
        || meta.get("rds").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let norm = normalize_pt_ascii(name);
    norm.contains("resex")
        || norm.contains("reserva extrativista")
        || norm.contains("reserva de desenvolvimento sustentavel")
}

fn indicator_raw_to_ppm(raw_x10k: i64) -> i64 {
    if raw_x10k <= 0 {
        return 0;
    }
    raw_x10k.clamp(0, 1_000_000)
}

/// Calcula os 2 escalares intraurbanos (`intra_mun_sanitation_gap_ppm` e `favela_sanitation_gap_ppm`)
/// em aritmética inteira `i128` a partir dos indicadores submunicipais reais em `territory_indicators`
/// e persiste nos municípios correspondentes. Nunca inventa valores na ausência de dados submunicipais.
pub fn compute_and_persist_intraurban_sanitation_gaps_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    valid_year: i64,
) -> StoreResult<IntraurbanSanitationSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    let mun_rows = if let Some(ref pid) = norm_uf {
        db.query_rows(
            "SELECT id FROM territories WHERE level = 'municipality' AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id FROM territories WHERE level = 'municipality'",
            &[],
        )?
    };
    let target_muns: BTreeSet<String> = mun_rows
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();
    if target_muns.is_empty() {
        return Ok(IntraurbanSanitationSyncReport {
            municipalities_evaluated: 0,
            intra_mun_gaps_upserted: 0,
            favela_gaps_upserted: 0,
        });
    }

    let mun_san_rows = db.query_rows(
        "SELECT territory_id, metric_value_x10000
         FROM territory_indicators
         WHERE metric_key = 'saneamento_adequado_pct' AND reference_year <= ?1
         ORDER BY reference_year ASC",
        &[SqlParam::Int(valid_year)],
    )?;
    let mut mun_sanitation: HashMap<String, i64> = HashMap::new();
    for r in mun_san_rows {
        let tid = r.get_string(0)?;
        if target_muns.contains(&tid) {
            mun_sanitation.insert(tid, indicator_raw_to_ppm(r.get_i64(1)?));
        }
    }

    let sub_rows = db.query_rows(
        "WITH RECURSIVE sub_tree(sub_id, mun_id, depth) AS (
            SELECT c.id, p.id, 1
            FROM territories c
            JOIN territories p ON p.id = c.parent_id
            WHERE p.level = 'municipality'
              AND c.level IN ('rpa_or_district', 'neighborhood', 'census_tract', 'custom_zone')
            UNION ALL
            SELECT c.id, st.mun_id, st.depth + 1
            FROM territories c
            JOIN sub_tree st ON c.parent_id = st.sub_id
            WHERE st.depth < 6
              AND c.level IN ('rpa_or_district', 'neighborhood', 'census_tract', 'custom_zone')
        )
        SELECT st.mun_id, t.id AS sub_id, t.name, COALESCE(t.metadata_json, '{}'),
               ti.metric_key, ti.metric_value_x10000, ti.reference_year
        FROM sub_tree st
        JOIN territories t ON t.id = st.sub_id
        JOIN territory_indicators ti ON ti.territory_id = t.id
        WHERE ti.metric_key IN ('saneamento_adequado_pct', 'agua_encanada_pct', 'esgotamento_sanitario_pct')
          AND ti.reference_year <= ?1
        ORDER BY st.mun_id ASC, t.id ASC, ti.reference_year DESC",
        &[SqlParam::Int(valid_year)],
    )?;

    let mut per_mun_sub: BTreeMap<String, BTreeMap<String, (i64, bool)>> = BTreeMap::new();
    for r in sub_rows {
        let mun_id = r.get_string(0)?;
        if !target_muns.contains(&mun_id) {
            continue;
        }
        let sub_id = r.get_string(1)?;
        let sub_name = r.get_string(2)?;
        let meta_raw = r.get_string(3)?;
        let metric_key = r.get_string(4)?;
        let val_x10k = r.get_i64(5)?;
        let meta_val: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        let is_fav = is_favela_marker(&sub_name, &meta_val);
        let entry = per_mun_sub.entry(mun_id).or_default();
        if !entry.contains_key(&sub_id) || metric_key == "saneamento_adequado_pct" {
            entry.insert(sub_id, (indicator_raw_to_ppm(val_x10k), is_fav));
        }
    }

    let now = utc_now_iso();
    let ref_period = valid_year.to_string();
    let mut intra_cnt = 0_usize;
    let mut favela_cnt = 0_usize;
    let eval_cnt = per_mun_sub.len();

    db.in_transaction(|tx| {
        for (mun_id, sub_map) in &per_mun_sub {
            if sub_map.len() >= 2 {
                let mut min_ppm = i64::MAX;
                let mut max_ppm = i64::MIN;
                for &(ppm, _) in sub_map.values() {
                    min_ppm = min_ppm.min(ppm);
                    max_ppm = max_ppm.max(ppm);
                }
                let intra_gap = (max_ppm - min_ppm).clamp(0, 1_000_000);
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(mun_id.as_str()),
                        SqlParam::from("intra_mun_sanitation_gap_ppm"),
                        SqlParam::Int(intra_gap.saturating_mul(10_000)),
                        SqlParam::from("ppm"),
                        SqlParam::Int(valid_year),
                        SqlParam::from("IBGE Censo 2022 / Capiba — Disparidade Intraurbana de Saneamento"),
                        SqlParam::from("https://censo2022.ibge.gov.br/"),
                        SqlParam::from(ref_period.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                intra_cnt += 1;
            }

            let mut fav_sum: i128 = 0;
            let mut fav_cnt: i128 = 0;
            let mut non_fav_sum: i128 = 0;
            let mut non_fav_cnt: i128 = 0;
            for &(ppm, is_fav) in sub_map.values() {
                if is_fav {
                    fav_sum += i128::from(ppm);
                    fav_cnt += 1;
                } else {
                    non_fav_sum += i128::from(ppm);
                    non_fav_cnt += 1;
                }
            }
            if fav_cnt > 0 {
                let fav_avg = (fav_sum + fav_cnt / 2) / fav_cnt;
                let baseline_ppm = if non_fav_cnt > 0 {
                    (non_fav_sum + non_fav_cnt / 2) / non_fav_cnt
                } else if let Some(&mun_ppm) = mun_sanitation.get(mun_id) {
                    i128::from(mun_ppm)
                } else {
                    continue;
                };
                let favela_gap =
                    i64::try_from((baseline_ppm - fav_avg).clamp(0, 1_000_000)).unwrap_or(0);
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(mun_id.as_str()),
                        SqlParam::from("favela_sanitation_gap_ppm"),
                        SqlParam::Int(favela_gap.saturating_mul(10_000)),
                        SqlParam::from("ppm"),
                        SqlParam::Int(valid_year),
                        SqlParam::from("IBGE Censo 2022 / Capiba — Gap de Saneamento em Favelas e Comunidades Urbanas"),
                        SqlParam::from("https://censo2022.ibge.gov.br/"),
                        SqlParam::from(ref_period.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                favela_cnt += 1;
            }
        }
        Ok(())
    })?;

    Ok(IntraurbanSanitationSyncReport {
        municipalities_evaluated: eval_cnt,
        intra_mun_gaps_upserted: intra_cnt,
        favela_gaps_upserted: favela_cnt,
    })
}

struct JurisdictionMeshSeedSpec {
    id: String,
    authority_unit_id: String,
    mesh_kind: String,
    mesh_code: String,
    mesh_name: String,
    territory_id: String,
    policy_domain_code: Option<String>,
    raci_role: String,
    priority_order: i64,
    excludes_municipal_prefecture: bool,
    source_name: String,
    metadata_json: String,
}

fn upsert_jurisdiction_mesh_tx(
    tx: &impl SqlExec,
    spec: &JurisdictionMeshSeedSpec,
    now: &str,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO authority_jurisdiction_meshes (
            id, authority_unit_id, mesh_kind, mesh_code, mesh_name,
            territory_id, policy_domain_code, raci_role, priority_order,
            excludes_municipal_prefecture, source_name, metadata_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET
            authority_unit_id = excluded.authority_unit_id,
            mesh_kind = excluded.mesh_kind,
            mesh_code = excluded.mesh_code,
            mesh_name = excluded.mesh_name,
            territory_id = excluded.territory_id,
            policy_domain_code = excluded.policy_domain_code,
            raci_role = excluded.raci_role,
            priority_order = excluded.priority_order,
            excludes_municipal_prefecture = excluded.excludes_municipal_prefecture,
            source_name = excluded.source_name,
            metadata_json = excluded.metadata_json",
        &[
            SqlParam::from(spec.id.as_str()),
            SqlParam::from(spec.authority_unit_id.as_str()),
            SqlParam::from(spec.mesh_kind.as_str()),
            SqlParam::from(spec.mesh_code.as_str()),
            SqlParam::from(spec.mesh_name.as_str()),
            SqlParam::from(spec.territory_id.as_str()),
            SqlParam::from(spec.policy_domain_code.as_deref()),
            SqlParam::from(spec.raci_role.as_str()),
            SqlParam::Int(spec.priority_order),
            SqlParam::Int(i64::from(spec.excludes_municipal_prefecture)),
            SqlParam::from(spec.source_name.as_str()),
            SqlParam::from(spec.metadata_json.as_str()),
            SqlParam::from(now),
        ],
    )?;
    Ok(())
}

/// Sincroniza camadas de jurisdição Classe (ii) em `authority_jurisdiction_meshes`
/// (Favelas/Comunidades Urbanas, 34 DSEIs/TIs, Quilombos, RESEX/RDS) + escalares intraurbanos
/// de saneamento a partir de dados reais em DB e registros opcionais parseados.
pub fn sync_class_ii_jurisdiction_meshes_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    valid_year: i64,
    extra_records: &[ClassIiMeshInput],
) -> StoreResult<ClassIiSyncReport> {
    let dsei_units_seeded = seed_class_ii_federal_authorities_db(db)?;

    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let terr_rows = db.query_rows(
        "SELECT id, parent_id, level, name, COALESCE(metadata_json, '{}') FROM territories",
        &[],
    )?;
    let mut terr_parent: HashMap<String, Option<String>> = HashMap::with_capacity(terr_rows.len());
    let mut terr_info: Vec<(String, String, String, Value)> = Vec::with_capacity(terr_rows.len());
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let lvl = r.get_string(2)?;
        let name = r.get_string(3)?;
        let meta_raw = r.get_string(4)?;
        let meta: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        terr_parent.insert(tid.clone(), pid);
        terr_info.push((tid, lvl, name, meta));
    }

    let resolve_uf = |tid: &str, meta: &Value| -> Option<String> {
        if let Some(uf) = meta
            .get("uf")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() == 2)
        {
            return Some(uf.to_ascii_uppercase());
        }
        let mut cur = Some(tid.to_owned());
        for _ in 0..10 {
            let Some(c) = cur else {
                break;
            };
            if let Some(rest) = c.strip_prefix("br-")
                && let Some(uf) = rest.split('-').next()
                && uf.len() == 2
                && uf.chars().all(|ch| ch.is_ascii_alphabetic())
            {
                return Some(uf.to_ascii_uppercase());
            }
            cur = terr_parent.get(&c).and_then(|p| p.clone());
        }
        None
    };

    let mut municipal_urb_auth_by_tid: HashMap<String, String> = HashMap::new();
    for r in db.query_rows(
        "SELECT at.territory_id, u.id
         FROM authority_territories at
         JOIN authority_units u ON u.id = at.authority_unit_id
         WHERE u.active = 1 AND u.scope_level = 'municipal' AND u.branch = 'executive'
         ORDER BY CASE
             WHEN COALESCE(u.policy_domain_code, '') LIKE '%infraestrutura_saneamento_habitacao%' THEN 0
             WHEN u.unit_kind = 'executive_head' THEN 1
             ELSE 2
         END, u.id ASC",
        &[],
    )? {
        let tid = r.get_string(0)?;
        let uid = r.get_string(1)?;
        municipal_urb_auth_by_tid.entry(tid).or_insert(uid);
    }
    let has_mcidades = db
        .query_opt("SELECT 1 FROM authority_units WHERE id = 'mcidades-br' LIMIT 1", &[])?
        .is_some();

    let mut meshes: BTreeMap<String, JurisdictionMeshSeedSpec> = BTreeMap::new();

    // 1. Marcadores territoriais explícitos (submunicipais / custom_zone / TI / Quilombo / RESEX / Favela)
    for (tid, _lvl, name, meta) in &terr_info {
        let uf_opt = resolve_uf(tid, meta);
        if let Some(ref want) = norm_uf
            && uf_opt.as_deref() != Some(want.as_str())
        {
            continue;
        }
        if is_favela_marker(name, meta) {
            let mut cur = Some(tid.clone());
            let mut auth_opt = None;
            for _ in 0..6 {
                let Some(c) = cur else { break };
                if let Some(uid) = municipal_urb_auth_by_tid.get(&c) {
                    auth_opt = Some(uid.clone());
                    break;
                }
                cur = terr_parent.get(&c).and_then(|p| p.clone());
            }
            let auth_id = auth_opt.or_else(|| has_mcidades.then(|| String::from("mcidades-br")));
            if let Some(uid) = auth_id {
                let id = format!("ajm:favela:{}", slugify(tid));
                meshes.insert(
                    id.clone(),
                    JurisdictionMeshSeedSpec {
                        id,
                        authority_unit_id: uid,
                        mesh_kind: String::from("favela_comunidade_urbana"),
                        mesh_code: slugify(tid),
                        mesh_name: name.clone(),
                        territory_id: tid.clone(),
                        policy_domain_code: Some(String::from("infraestrutura_saneamento_habitacao")),
                        raci_role: String::from("primary_executor"),
                        priority_order: 1,
                        excludes_municipal_prefecture: false,
                        source_name: String::from("IBGE Censo 2022 — Favelas e Comunidades Urbanas"),
                        metadata_json: json!({"class":"ii","layer":"favela_comunidade_urbana"}).to_string(),
                    },
                );
            }
        }
        if is_ti_marker(name, meta) {
            let dsei_hint = meta
                .get("dsei_code")
                .and_then(Value::as_str)
                .or_else(|| meta.get("dsei").and_then(Value::as_str));
            let dseis = resolve_official_dsei(dsei_hint, uf_opt.as_deref());
            for dsei in dseis {
                let id_dsei = format!("ajm:dsei:{}:{}", slugify(tid), slugify(dsei.code));
                meshes.insert(
                    id_dsei.clone(),
                    JurisdictionMeshSeedSpec {
                        id: id_dsei,
                        authority_unit_id: String::from(dsei.unit_id),
                        mesh_kind: String::from("dsei_sesai"),
                        mesh_code: String::from(dsei.code),
                        mesh_name: String::from(dsei.name),
                        territory_id: tid.clone(),
                        policy_domain_code: Some(String::from("saude")),
                        raci_role: String::from("primary_executor"),
                        priority_order: 1,
                        excludes_municipal_prefecture: true,
                        source_name: String::from("SESAI/MS — DSEI"),
                        metadata_json: json!({"class":"ii","dsei_code":dsei.code}).to_string(),
                    },
                );
            }
            let id_funai = format!("ajm:ti:{}", slugify(tid));
            meshes.insert(
                id_funai.clone(),
                JurisdictionMeshSeedSpec {
                    id: id_funai,
                    authority_unit_id: String::from("funai-br"),
                    mesh_kind: String::from("terra_indigena"),
                    mesh_code: slugify(tid),
                    mesh_name: name.clone(),
                    territory_id: tid.clone(),
                    policy_domain_code: None,
                    raci_role: String::from("articulator_requester"),
                    priority_order: 2,
                    excludes_municipal_prefecture: true,
                    source_name: String::from("FUNAI"),
                    metadata_json: json!({"class":"ii","layer":"terra_indigena"}).to_string(),
                },
            );
        }
        if is_quilombo_marker(name, meta) {
            let id = format!("ajm:quilombo:{}", slugify(tid));
            meshes.insert(
                id.clone(),
                JurisdictionMeshSeedSpec {
                    id,
                    authority_unit_id: String::from("incra-palmares-br"),
                    mesh_kind: String::from("quilombo"),
                    mesh_code: slugify(tid),
                    mesh_name: name.clone(),
                    territory_id: tid.clone(),
                    policy_domain_code: None,
                    raci_role: String::from("articulator_requester"),
                    priority_order: 1,
                    excludes_municipal_prefecture: false,
                    source_name: String::from("INCRA / Fundação Cultural Palmares"),
                    metadata_json: json!({"class":"ii","layer":"quilombo"}).to_string(),
                },
            );
        }
        if is_resex_rds_marker(name, meta) {
            let id = format!("ajm:resex:{}", slugify(tid));
            meshes.insert(
                id.clone(),
                JurisdictionMeshSeedSpec {
                    id,
                    authority_unit_id: String::from("icmbio-br"),
                    mesh_kind: String::from("resex"),
                    mesh_code: slugify(tid),
                    mesh_name: name.clone(),
                    territory_id: tid.clone(),
                    policy_domain_code: Some(String::from("meio_ambiente_defesa_civil")),
                    raci_role: String::from("primary_executor"),
                    priority_order: 1,
                    excludes_municipal_prefecture: false,
                    source_name: String::from("ICMBio / CNUC (RESEX/RDS)"),
                    metadata_json: json!({"class":"ii","layer":"resex_rds"}).to_string(),
                },
            );
        }
    }

    // 2. Indicadores censitários reais (IBGE 2022 Tabelas 9883 Favelas, 9718 Indígenas, 9578 Quilombolas)
    let ind_rows = db.query_rows(
        "SELECT ti.territory_id, ti.metric_key, ti.metric_value_x10000, t.name, COALESCE(t.metadata_json, '{}')
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE ti.metric_key IN (
               'favelas_comunidades_urbanas_qtd',
               'favelas_comunidades_urbanas_count',
               'populacao_indigena',
               'populacao_quilombola'
         )
           AND ti.metric_value_x10000 > 0",
        &[],
    )?;
    for r in ind_rows {
        let tid = r.get_string(0)?;
        let key = r.get_string(1)?;
        let name = r.get_string(3)?;
        let meta_raw = r.get_string(4)?;
        let meta: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        let uf_opt = resolve_uf(&tid, &meta);
        if let Some(ref want) = norm_uf
            && uf_opt.as_deref() != Some(want.as_str())
        {
            continue;
        }
        match key.as_str() {
            "favelas_comunidades_urbanas_qtd" | "favelas_comunidades_urbanas_count" => {
                if let Some(uid) = municipal_urb_auth_by_tid
                    .get(&tid)
                    .cloned()
                    .or_else(|| has_mcidades.then(|| String::from("mcidades-br")))
                {
                    let id = format!("ajm:favela-mun:{}", slugify(&tid));
                    meshes.entry(id.clone()).or_insert(JurisdictionMeshSeedSpec {
                        id,
                        authority_unit_id: uid,
                        mesh_kind: String::from("favela_comunidade_urbana"),
                        mesh_code: slugify(&tid),
                        mesh_name: format!("Favelas e Comunidades Urbanas — {name}"),
                        territory_id: tid,
                        policy_domain_code: Some(String::from("infraestrutura_saneamento_habitacao")),
                        raci_role: String::from("primary_executor"),
                        priority_order: 2,
                        excludes_municipal_prefecture: false,
                        source_name: String::from("IBGE Censo 2022 SIDRA 9883"),
                        metadata_json: json!({"class":"ii","source_metric":key}).to_string(),
                    });
                }
            }
            "populacao_indigena" => {
                let dsei_hint = meta
                    .get("dsei_code")
                    .and_then(Value::as_str)
                    .or_else(|| meta.get("dsei").and_then(Value::as_str));
                let dseis = resolve_official_dsei(dsei_hint, uf_opt.as_deref());
                for dsei in dseis {
                    let id_dsei = format!("ajm:dsei-mun:{}:{}", slugify(&tid), slugify(dsei.code));
                    meshes.entry(id_dsei.clone()).or_insert(JurisdictionMeshSeedSpec {
                        id: id_dsei,
                        authority_unit_id: String::from(dsei.unit_id),
                        mesh_kind: String::from("dsei_sesai"),
                        mesh_code: String::from(dsei.code),
                        mesh_name: String::from(dsei.name),
                        territory_id: tid.clone(),
                        policy_domain_code: Some(String::from("saude")),
                        raci_role: String::from("articulator_requester"),
                        priority_order: 2,
                        excludes_municipal_prefecture: false,
                        source_name: String::from("IBGE Censo 2022 SIDRA 9718 / SESAI"),
                        metadata_json: json!({"class":"ii","dsei_code":dsei.code}).to_string(),
                    });
                }
                let id_funai = format!("ajm:ti-mun:{}", slugify(&tid));
                meshes.entry(id_funai.clone()).or_insert(JurisdictionMeshSeedSpec {
                    id: id_funai,
                    authority_unit_id: String::from("funai-br"),
                    mesh_kind: String::from("terra_indigena"),
                    mesh_code: slugify(&tid),
                    mesh_name: format!("Atenção Indígena — {name}"),
                    territory_id: tid,
                    policy_domain_code: None,
                    raci_role: String::from("articulator_requester"),
                    priority_order: 3,
                    excludes_municipal_prefecture: false,
                    source_name: String::from("IBGE Censo 2022 SIDRA 9718 / FUNAI"),
                    metadata_json: json!({"class":"ii","source_metric":key}).to_string(),
                });
            }
            "populacao_quilombola" => {
                let id = format!("ajm:quilombo-mun:{}", slugify(&tid));
                meshes.entry(id.clone()).or_insert(JurisdictionMeshSeedSpec {
                    id,
                    authority_unit_id: String::from("incra-palmares-br"),
                    mesh_kind: String::from("quilombo"),
                    mesh_code: slugify(&tid),
                    mesh_name: format!("População Quilombola — {name}"),
                    territory_id: tid,
                    policy_domain_code: None,
                    raci_role: String::from("articulator_requester"),
                    priority_order: 2,
                    excludes_municipal_prefecture: false,
                    source_name: String::from("IBGE Censo 2022 SIDRA 9578 / Palmares"),
                    metadata_json: json!({"class":"ii","source_metric":key}).to_string(),
                });
            }
            _ => {}
        }
    }

    // 3. Registros explícitos parseados de fontes oficiais externas
    for rec in extra_records {
        let uf_opt = resolve_uf(&rec.territory_id, &Value::Null);
        let tid_slug = slugify(&rec.territory_id);
        let code_slug = slugify(&rec.mesh_code);
        match rec.mesh_kind.as_str() {
            "dsei_sesai" => {
                let dsei_hint = rec
                    .dsei_code
                    .as_deref()
                    .or_else(|| (!rec.mesh_name.trim().is_empty()).then_some(rec.mesh_name.as_str()));
                let dseis = resolve_official_dsei(dsei_hint, uf_opt.as_deref());
                for dsei in dseis {
                    let id = format!(
                        "ajm:ext-dsei:{tid_slug}:{code_slug}:{}",
                        slugify(dsei.code)
                    );
                    meshes.insert(
                        id.clone(),
                        JurisdictionMeshSeedSpec {
                            id,
                            authority_unit_id: String::from(dsei.unit_id),
                            mesh_kind: String::from("dsei_sesai"),
                            mesh_code: String::from(dsei.code),
                            mesh_name: rec.mesh_name.clone(),
                            territory_id: rec.territory_id.clone(),
                            policy_domain_code: Some(String::from("saude")),
                            raci_role: String::from("primary_executor"),
                            priority_order: 1,
                            excludes_municipal_prefecture: rec.excludes_municipal_prefecture,
                            source_name: rec.source_name.clone(),
                            metadata_json: json!({"class":"ii","dsei_code":dsei.code}).to_string(),
                        },
                    );
                }
            }
            "terra_indigena" => {
                let id = format!("ajm:ext-ti:{tid_slug}:{code_slug}");
                meshes.insert(
                    id.clone(),
                    JurisdictionMeshSeedSpec {
                        id,
                        authority_unit_id: String::from("funai-br"),
                        mesh_kind: String::from("terra_indigena"),
                        mesh_code: rec.mesh_code.clone(),
                        mesh_name: rec.mesh_name.clone(),
                        territory_id: rec.territory_id.clone(),
                        policy_domain_code: None,
                        raci_role: String::from("articulator_requester"),
                        priority_order: 2,
                        excludes_municipal_prefecture: rec.excludes_municipal_prefecture,
                        source_name: rec.source_name.clone(),
                        metadata_json: json!({"class":"ii","layer":"terra_indigena"}).to_string(),
                    },
                );
            }
            "quilombo" => {
                let id = format!("ajm:ext-quilombo:{tid_slug}:{code_slug}");
                meshes.insert(
                    id.clone(),
                    JurisdictionMeshSeedSpec {
                        id,
                        authority_unit_id: String::from("incra-palmares-br"),
                        mesh_kind: String::from("quilombo"),
                        mesh_code: rec.mesh_code.clone(),
                        mesh_name: rec.mesh_name.clone(),
                        territory_id: rec.territory_id.clone(),
                        policy_domain_code: None,
                        raci_role: String::from("articulator_requester"),
                        priority_order: 1,
                        excludes_municipal_prefecture: false,
                        source_name: rec.source_name.clone(),
                        metadata_json: json!({"class":"ii","layer":"quilombo"}).to_string(),
                    },
                );
            }
            "resex" => {
                let id = format!("ajm:ext-resex:{tid_slug}:{code_slug}");
                meshes.insert(
                    id.clone(),
                    JurisdictionMeshSeedSpec {
                        id,
                        authority_unit_id: String::from("icmbio-br"),
                        mesh_kind: String::from("resex"),
                        mesh_code: rec.mesh_code.clone(),
                        mesh_name: rec.mesh_name.clone(),
                        territory_id: rec.territory_id.clone(),
                        policy_domain_code: Some(String::from("meio_ambiente_defesa_civil")),
                        raci_role: String::from("primary_executor"),
                        priority_order: 1,
                        excludes_municipal_prefecture: false,
                        source_name: rec.source_name.clone(),
                        metadata_json: json!({"class":"ii","layer":"resex_rds"}).to_string(),
                    },
                );
            }
            _ => {
                if let Some(uid) = municipal_urb_auth_by_tid
                    .get(&rec.territory_id)
                    .cloned()
                    .or_else(|| has_mcidades.then(|| String::from("mcidades-br")))
                {
                    let id = format!("ajm:ext-favela:{tid_slug}:{code_slug}");
                    meshes.insert(
                        id.clone(),
                        JurisdictionMeshSeedSpec {
                            id,
                            authority_unit_id: uid,
                            mesh_kind: String::from("favela_comunidade_urbana"),
                            mesh_code: rec.mesh_code.clone(),
                            mesh_name: rec.mesh_name.clone(),
                            territory_id: rec.territory_id.clone(),
                            policy_domain_code: Some(String::from("infraestrutura_saneamento_habitacao")),
                            raci_role: String::from("primary_executor"),
                            priority_order: 1,
                            excludes_municipal_prefecture: false,
                            source_name: rec.source_name.clone(),
                            metadata_json: json!({"class":"ii","layer":"favela_comunidade_urbana"}).to_string(),
                        },
                    );
                }
            }
        }
    }

    let now = utc_now_iso();
    let mut favela_cnt = 0_usize;
    let mut dsei_ti_cnt = 0_usize;
    let mut quilombo_cnt = 0_usize;
    let mut resex_cnt = 0_usize;

    db.in_transaction(|tx| {
        for spec in meshes.values() {
            upsert_jurisdiction_mesh_tx(tx, spec, &now)?;
            match spec.mesh_kind.as_str() {
                "favela_comunidade_urbana" => favela_cnt += 1,
                "dsei_sesai" | "terra_indigena" => dsei_ti_cnt += 1,
                "quilombo" => quilombo_cnt += 1,
                "resex" => resex_cnt += 1,
                _ => {}
            }
        }
        Ok(())
    })?;

    let san_rep = compute_and_persist_intraurban_sanitation_gaps_db(db, uf_filter, valid_year)?;

    Ok(ClassIiSyncReport {
        status: String::from(if !meshes.is_empty() || san_rep.intra_mun_gaps_upserted > 0 {
            "synced"
        } else {
            "seeded_authorities_only"
        }),
        dsei_units_seeded,
        meshes_upserted: meshes.len(),
        favela_meshes: favela_cnt,
        dsei_ti_meshes: dsei_ti_cnt,
        quilombo_meshes: quilombo_cnt,
        resex_rds_meshes: resex_cnt,
        intra_mun_gaps_upserted: san_rep.intra_mun_gaps_upserted,
        favela_gaps_upserted: san_rep.favela_gaps_upserted,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use capiba_store::regional_repo::get_territory_intersectional_sanitation_gaps_db;
    use capiba_store::routing_repo::resolve_matrix_targets;
    use std::path::Path;

    #[test]
    fn official_34_dseis_catalog_is_complete_and_unique() {
        assert_eq!(OFFICIAL_34_DSEIS.len(), 34);
        let codes: BTreeSet<&str> = OFFICIAL_34_DSEIS.iter().map(|d| d.code).collect();
        let ids: BTreeSet<&str> = OFFICIAL_34_DSEIS.iter().map(|d| d.unit_id).collect();
        assert_eq!(codes.len(), 34);
        assert_eq!(ids.len(), 34);

        let yan = resolve_official_dsei(Some("DSEI-YAN"), None);
        assert_eq!(yan.len(), 1);
        assert_eq!(yan[0].unit_id, "dsei-yanomami");

        let pe = resolve_official_dsei(None, Some("PE"));
        assert_eq!(pe.len(), 1);
        assert_eq!(pe[0].unit_id, "dsei-pernambuco");

        // Amazonas must preserve all matching DSEIs (7 AM-primary + 3 interstate = 10), never erasing 6 DSEIs!
        let am = resolve_official_dsei(None, Some("AM"));
        let am_ids: BTreeSet<&str> = am.iter().map(|d| d.unit_id).collect();
        assert_eq!(am_ids.len(), 10);
        for expected in [
            "dsei-alto-rio-negro",
            "dsei-alto-rio-solimoes",
            "dsei-manaus",
            "dsei-medio-rio-purus",
            "dsei-medio-rio-solimoes",
            "dsei-parintins",
            "dsei-vale-do-javari",
        ] {
            assert!(am_ids.contains(expected), "missing AM DSEI {expected}");
        }

        // Unknown/unmatched UF must return empty instead of falsely falling back to DSEI-ALSE.
        assert!(resolve_official_dsei(None, Some("DF")).is_empty());
        assert!(resolve_official_dsei(None, None).is_empty());
    }

    #[test]
    fn syncs_class_ii_meshes_ti_routing_without_prefecture_and_sanitation_gaps() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-08T00:00:00Z";
        conn.execute_batch(&format!(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, pilot_priority) VALUES
                ('saude', 'Saúde', '10', 1),
                ('infraestrutura_saneamento_habitacao', 'Infraestrutura', '17', 1),
                ('meio_ambiente_defesa_civil', 'Meio Ambiente', '18', 1);
             INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', NULL, '{{}}', '{now}'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{{\"uf\":\"PE\"}}', '{now}'),
                ('br-pe-pesqueira', 'br-pe', 'municipality', 'Pesqueira', '2610905', '{{\"uf\":\"PE\"}}', '{now}'),
                ('br-pe-pesqueira-ti-xukuru', 'br-pe-pesqueira', 'custom_zone', 'TI Xukuru', NULL, '{{\"ti\":true,\"dsei_code\":\"DSEI-PER\"}}', '{now}'),
                ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{{\"uf\":\"PE\"}}', '{now}'),
                ('rec-bv', 'br-pe-recife', 'neighborhood', 'Boa Viagem', NULL, '{{}}', '{now}'),
                ('rec-coque', 'br-pe-recife', 'neighborhood', 'Coque', NULL, '{{\"is_favela\":true}}', '{now}'),
                ('br-pa', 'br', 'state', 'Pará', '15', '{{\"uf\":\"PA\"}}', '{now}'),
                ('br-pa-gurupa-resex', 'br-pa', 'custom_zone', 'RESEX Gurupá-Melgaço', NULL, '{{\"resex\":true}}', '{now}'),
                ('br-ba', 'br', 'state', 'Bahia', '29', '{{\"uf\":\"BA\"}}', '{now}'),
                ('br-ba-riovelho-quilombo', 'br-ba', 'custom_zone', 'Quilombo Rio das Rãs', NULL, '{{\"quilombo\":true}}', '{now}');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, active, created_at) VALUES
                ('pref-pesqueira', 'Prefeitura de Pesqueira', 'executive', 'executive_head', 'municipal', 1, 1, '{now}'),
                ('pref-recife', 'Prefeitura do Recife', 'executive', 'executive_head', 'municipal', 1, 1, '{now}'),
                ('tce-pe', 'TCE-PE', 'audit_and_control', 'audit_court', 'state', 1, 1, '{now}');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('pref-pesqueira', 'br-pe-pesqueira', 'primary'),
                ('pref-recife', 'br-pe-recife', 'primary'),
                ('tce-pe', 'br-pe', 'primary');
             INSERT OR IGNORE INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r-sau-exec', 'saude', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'primary_executor', 1, 0, 'Executivo'),
                ('r-sau-tc', 'saude', 'service_or_infrastructure_gap', 'municipal', 'audit_court', 'state', 'audit_control', 3, 0, 'TCE');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-recife', 'saneamento_adequado_pct', 700000, '%', 2024, 'SNIS', '{now}'),
                ('rec-bv', 'saneamento_adequado_pct', 900000, '%', 2024, 'Censo', '{now}'),
                ('rec-coque', 'saneamento_adequado_pct', 300000, '%', 2024, 'Censo', '{now}');"
        ))
        .expect("seed class ii");

        let db = CivicSqlDb::from_sqlite_connection(conn);
        let rep = sync_class_ii_jurisdiction_meshes_db(&db, None, 2024, &[])
            .expect("sync class ii");
        assert_eq!(rep.dsei_units_seeded, 34);
        assert!(rep.favela_meshes >= 1);
        assert!(rep.dsei_ti_meshes >= 2);
        assert!(rep.quilombo_meshes >= 1);
        assert!(rep.resex_rds_meshes >= 1);
        assert_eq!(rep.intra_mun_gaps_upserted, 1);
        assert_eq!(rep.favela_gaps_upserted, 1);

        // 1. Verifica que TI Xukuru roteia para DSEI Pernambuco + FUNAI e exclui pref-pesqueira!
        db.with_sqlite_conn(|c| {
            let targets = resolve_matrix_targets(
                c,
                "br-pe-pesqueira-ti-xukuru",
                "saude",
                "service_or_infrastructure_gap",
                "municipal",
                None,
            )
            .expect("resolve ti targets");
            assert!(targets.iter().any(|t| t.authority_unit_id == "dsei-pernambuco"));
            assert!(targets.iter().any(|t| t.authority_unit_id == "funai-br"));
            assert!(!targets.iter().any(|t| t.authority_unit_id == "pref-pesqueira"));
            Ok(())
        })
        .unwrap();

        // 2. Verifica escalares intraurbanos persistidos e lidos corretamente por `capiba-store`
        let gaps = get_territory_intersectional_sanitation_gaps_db(&db, "br-pe-recife", 2024)
            .expect("get gaps");
        assert_eq!(gaps.intra_mun_sanitation_gap_ppm, Some(600_000));
        assert_eq!(gaps.favela_sanitation_gap_ppm, Some(600_000));
    }

    #[test]
    fn syncs_favelas_qtd_metric_and_all_am_dseis_without_erasing_six_dseis() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-08T00:00:00Z";
        conn.execute_batch(&format!(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, pilot_priority) VALUES
                ('saude', 'Saúde', '10', 1),
                ('infraestrutura_saneamento_habitacao', 'Infraestrutura', '17', 1);
             INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', NULL, '{{}}', '{now}'),
                ('br-am', 'br', 'state', 'Amazonas', '13', '{{\"uf\":\"AM\"}}', '{now}'),
                ('br-am-manaus', 'br-am', 'municipality', 'Manaus', '1302603', '{{\"uf\":\"AM\"}}', '{now}');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, active, created_at) VALUES
                ('pref-manaus', 'Prefeitura de Manaus', 'executive', 'executive_head', 'municipal', 1, 1, '{now}');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('pref-manaus', 'br-am-manaus', 'primary');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-am-manaus', 'favelas_comunidades_urbanas_qtd', 710000, 'unidades', 2022, 'IBGE SIDRA 9883', '{now}'),
                ('br-am-manaus', 'populacao_indigena', 710000000, 'habitantes', 2022, 'IBGE SIDRA 9718', '{now}');"
        ))
        .expect("seed am");

        let db = CivicSqlDb::from_sqlite_connection(conn);
        let rep = sync_class_ii_jurisdiction_meshes_db(&db, Some("AM"), 2024, &[])
            .expect("sync am class ii");
        assert!(
            rep.favela_meshes >= 1,
            "favelas_comunidades_urbanas_qtd must trigger Class (ii) favela mesh, got {}",
            rep.favela_meshes
        );

        let dsei_rows = db
            .query_rows(
                "SELECT authority_unit_id FROM authority_jurisdiction_meshes
                 WHERE territory_id = 'br-am-manaus' AND mesh_kind = 'dsei_sesai'",
                &[],
            )
            .expect("query am dsei meshes");
        let seeded_units: BTreeSet<String> = dsei_rows
            .into_iter()
            .filter_map(|r| r.get_string(0).ok())
            .collect();
        assert_eq!(
            seeded_units.len(),
            10,
            "all 10 AM DSEIs must be preserved instead of erasing 6+ DSEIs"
        );
    }
}
