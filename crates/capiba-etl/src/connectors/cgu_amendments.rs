//! Official CGU Parliamentary Amendments connector (2014-2026 national ZIP — Axis A + CSR graph).
//!
//! Downloads CGU `EmendasParlamentares.zip`, matches municipal IBGE-7 recipients across
//! individual/bench/committee/rapporteur amendments, and aggregates committed & paid BRL totals.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::common::neighborhood_match::slugify;
use crate::common::checked_cents_to_x10000;
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};

pub const CGU_EMENDAS_ZIP_URL: &str =
    "https://portaldatransparencia.gov.br/download-de-dados/emendas-parlamentares/UNICO";

#[derive(Debug, Clone)]
pub struct CguEmendaRow {
    pub codigo_emenda: String,
    pub ano: i64,
    pub tipo_emenda: String,
    pub autor_codigo: String,
    pub autor_nome: String,
    pub ibge7: String,
    pub funcao_codigo: String,
    pub policy_domain_code: &'static str,
    pub empenhado_cents: i64,
    pub pago_cents: i64,
    pub regional_uf: Option<String>,
    pub regional_scope: Option<String>,
    pub regional_agency: Option<String>,
    pub beneficiary_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CguEmendasSyncReport {
    pub rows_parsed: usize,
    pub municipalities_touched: usize,
    pub regional_territories_touched: usize,
    pub amendments_upserted: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub source_url: String,
}

fn map_loa_func_code_to_domain(func_code: &str, func_name: &str) -> &'static str {
    match func_code.trim() {
        "12" => "educacao",
        "10" => "saude",
        "08" => "assistencia_social",
        "14" => "infancia_juventude",
        "13" | "27" => "cultura_esporte_lazer",
        "15" | "16" | "17" => "infraestrutura_saneamento_habitacao",
        "06" => "seguranca_ordem_publica",
        "18" => "meio_ambiente_defesa_civil",
        "26" => "mobilidade_transporte",
        "04" => "orcamento_integridade_administracao",
        _ => {
            let norm = normalize_pt_ascii(func_name);
            if norm.contains("educac") {
                "educacao"
            } else if norm.contains("saude") {
                "saude"
            } else if norm.contains("assistenc") {
                "assistencia_social"
            } else if norm.contains("urbanis") || norm.contains("habitac") || norm.contains("saneam") {
                "infraestrutura_saneamento_habitacao"
            } else if norm.contains("cultur") || norm.contains("desporto") {
                "cultura_esporte_lazer"
            } else if norm.contains("transporte") {
                "mobilidade_transporte"
            } else if norm.contains("seguranca") {
                "seguranca_ordem_publica"
            } else if norm.contains("ambient") {
                "meio_ambiente_defesa_civil"
            } else {
                "orcamento_integridade_administracao"
            }
        }
    }
}

fn parse_brl_cents(raw: Option<&str>) -> i64 {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    let clean = s.replace('.', "").replace(',', ".");
    clean
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| (v * 100.0).round() as i64)
        .unwrap_or(0)
}

fn detect_regional_agency(fields: &[Option<String>]) -> Option<String> {
    const AGENCIES: &[&str] = &["CODEVASF", "DNOCS", "DNIT", "SUDENE", "SUDAM", "SUDECO", "FUNASA"];
    for f in fields.iter().flatten() {
        let up = normalize_pt_ascii(f).to_ascii_uppercase();
        for &ag in AGENCIES {
            if up.contains(ag) {
                return Some(String::from(ag));
            }
        }
    }
    None
}

fn normalize_uf_token(raw: &str) -> Option<String> {
    let up = normalize_pt_ascii(raw).trim().to_ascii_uppercase();
    const VALID_UFS: &[&str] = &[
        "AC", "AL", "AM", "AP", "BA", "CE", "DF", "ES", "GO", "MA", "MG", "MS", "MT", "PA",
        "PB", "PE", "PI", "PR", "RJ", "RN", "RO", "RR", "RS", "SC", "SE", "SP", "TO",
    ];
    if VALID_UFS.contains(&up.as_str()) {
        return Some(up);
    }
    for uf in VALID_UFS {
        if up == format!("{uf} (UF)") || up.ends_with(&format!(" - {uf}")) || up.ends_with(&format!("/{uf}")) {
            return Some((*uf).to_owned());
        }
    }
    match up.as_str() {
        "PERNAMBUCO" | "PERNAMBUCO (UF)" => Some(String::from("PE")),
        "BAHIA" | "BAHIA (UF)" => Some(String::from("BA")),
        "CEARA" | "CEARA (UF)" => Some(String::from("CE")),
        "MINAS GERAIS" | "MINAS GERAIS (UF)" => Some(String::from("MG")),
        "PIAUI" | "PIAUI (UF)" => Some(String::from("PI")),
        "SAO PAULO" | "SAO PAULO (UF)" => Some(String::from("SP")),
        "RIO DE JANEIRO" | "RIO DE JANEIRO (UF)" => Some(String::from("RJ")),
        _ => None,
    }
}

fn is_non_informative_loc(raw: &str) -> bool {
    let norm = normalize_pt_ascii(raw);
    norm.is_empty()
        || norm == "-"
        || norm == "-1"
        || norm.contains("sem informacao")
        || norm.contains("nao informado")
}

pub(crate) fn parse_cgu_emendas_csv(raw_bytes: &[u8]) -> Vec<CguEmendaRow> {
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

    let i_cod = find_col(&["codigo_da_emenda", "codigo_emenda"]);
    let i_ano = find_col(&["ano_da_emenda", "ano_emenda"]);
    let i_tipo = find_col(&["tipo_de_emenda", "tipo_emenda"]);
    let i_acod = find_col(&["codigo_do_autor_da_emenda", "codigo_autor"]);
    let i_anom = find_col(&["nome_do_autor_da_emenda", "nome_autor", "autor"]);
    let i_ibge = find_col(&["codigo_municipio_ibge", "cod_municipio_ibge"]);
    let i_uf = find_col(&["uf", "sigla_uf", "uf_aplicacao", "uf_favorecido"]);
    let i_mun = find_col(&["municipio", "nome_municipio", "municipio_aplicacao"]);
    let i_loc = find_col(&[
        "localidade_de_aplicacao",
        "localidade_aplicacao",
        "localidade_do_gasto",
        "localidade",
        "municipio",
        "regiao",
        "regiao_aplicacao",
    ]);
    let i_org = find_col(&[
        "nome_orgao",
        "orgao",
        "nome_orgao_superior",
        "orgao_superior",
        "unidade_orcamentaria",
        "nome_unidade_orcamentaria",
        "orgao_orcamentario",
    ]);
    let i_fav = find_col(&[
        "nome_favorecido",
        "favorecido",
        "nome_do_favorecido",
        "beneficiario",
    ]);
    let i_acao = find_col(&["acao", "nome_acao", "programa", "nome_programa", "subtitulo"]);
    let i_fcod = find_col(&["codigo_funcao", "funcao"]);
    let i_fnom = find_col(&["nome_funcao", "descricao_funcao"]);
    let i_emp = find_col(&["valor_empenhado"]);
    let i_pag = find_col(&["valor_pago"]);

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
        let mut ibge7 = digits_only(&get(i_ibge).unwrap_or_default());
        let uf_raw = get(i_uf).filter(|s| !is_non_informative_loc(s));
        let mun_raw = get(i_mun).filter(|s| !is_non_informative_loc(s));
        let loc_raw = mun_raw.or_else(|| get(i_loc).filter(|s| !is_non_informative_loc(s)));
        let org_raw = get(i_org).filter(|s| !is_non_informative_loc(s));
        let fav_raw = get(i_fav).filter(|s| !is_non_informative_loc(s));
        let acao_raw = get(i_acao).filter(|s| !is_non_informative_loc(s));
        let tipo_emenda = get(i_tipo).unwrap_or_else(|| String::from("Emenda Parlamentar"));

        let regional_agency = detect_regional_agency(&[
            org_raw.clone(),
            fav_raw.clone(),
            acao_raw.clone(),
            loc_raw.clone(),
            Some(tipo_emenda.clone()),
        ]);
        let regional_uf = uf_raw
            .as_deref()
            .and_then(normalize_uf_token)
            .or_else(|| loc_raw.as_deref().and_then(normalize_uf_token));

        if ibge7.len() != 7
            && let Some(ref loc) = loc_raw
        {
            let loc_digits = digits_only(loc);
            if loc_digits.len() == 7 {
                ibge7 = loc_digits;
            }
        }

        let is_regional_or_beneficiary = regional_agency.is_some()
            || regional_uf.is_some()
            || loc_raw.is_some()
            || fav_raw.is_some();

        if ibge7.len() != 7 && !is_regional_or_beneficiary {
            continue;
        }
        let ano = get(i_ano).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
        if ano < 2014 {
            continue;
        }
        let empenhado_cents = parse_brl_cents(get(i_emp).as_deref());
        let pago_cents = parse_brl_cents(get(i_pag).as_deref());
        if empenhado_cents == 0 && pago_cents == 0 {
            continue;
        }
        let autor_nome = get(i_anom).unwrap_or_else(|| String::from("Parlamentar CGU"));
        let autor_codigo = get(i_acod).unwrap_or_else(|| slugify(&autor_nome));
        let codigo_emenda = get(i_cod).unwrap_or_else(|| format!("{ano}-{autor_codigo}"));
        let funcao_codigo = get(i_fcod).unwrap_or_else(|| String::from("04"));
        let func_name = get(i_fnom).unwrap_or_default();
        let policy_domain_code = map_loa_func_code_to_domain(&funcao_codigo, &func_name);

        let regional_scope = if ibge7.len() == 7 {
            None
        } else {
            loc_raw
                .or(acao_raw)
                .or(regional_agency.clone())
                .or_else(|| regional_uf.clone())
        };

        out.push(CguEmendaRow {
            codigo_emenda,
            ano,
            tipo_emenda,
            autor_codigo,
            autor_nome,
            ibge7: if ibge7.len() == 7 { ibge7 } else { String::new() },
            funcao_codigo,
            policy_domain_code,
            empenhado_cents,
            pago_cents,
            regional_uf,
            regional_scope,
            regional_agency,
            beneficiary_name: fav_raw,
        });
    }
    out
}

pub(crate) fn is_cgu_transf_especial(tipo_emenda: &str) -> bool {
    let norm = normalize_pt_ascii(tipo_emenda);
    norm.contains("transferencia especial")
        || norm.contains("transferencias especiais")
        || norm.contains("emenda pix")
        || norm.contains("emendas pix")
}

#[allow(clippy::too_many_arguments)]
fn persist_cgu_agg_metrics(
    tx: &impl capiba_store::sql_db::SqlExec,
    ind_sql: &str,
    tid: &str,
    fiscal_year: i64,
    agg: &CguMunYearAgg,
    prefix: &str,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let ref_period = fiscal_year.to_string();
    let count_x10000 = i64::try_from(agg.count)
        .ok()
        .and_then(|c| c.checked_mul(10_000));
    let emp_key = format!("{prefix}_empenhado_brl");
    let pag_key = format!("{prefix}_pago_brl");
    let cnt_key = format!("{prefix}_count");
    let mut written = 0_usize;
    for (key, val_x10000_opt, unit) in [
        (emp_key.as_str(), checked_cents_to_x10000(agg.empenhado_cents), "BRL"),
        (pag_key.as_str(), checked_cents_to_x10000(agg.pago_cents), "BRL"),
        (cnt_key.as_str(), count_x10000, "emendas"),
    ] {
        let Some(val_x10000) = val_x10000_opt else {
            continue;
        };
        tx.execute(
            ind_sql,
            &[
                SqlParam::from(tid),
                SqlParam::from(key),
                SqlParam::Int(val_x10000),
                SqlParam::from(unit),
                SqlParam::Int(fiscal_year),
                SqlParam::from(source_url),
                SqlParam::from(&ref_period),
                SqlParam::from(now),
            ],
        )?;
        written += 1;
    }
    Ok(written)
}

#[derive(Default)]
struct CguMunYearAgg {
    empenhado_cents: i128,
    pago_cents: i128,
    count: usize,
}

struct CguMunTotalAgg {
    empenhado_cents: i128,
    pago_cents: i128,
    count: usize,
    min_year: i64,
    max_year: i64,
}

fn federal_legislature_for_year(ano: i64, ref_date_ymd: &str) -> (i64, String, String, &'static str, &'static str) {
    let start_yr = ano - (ano - 2015).rem_euclid(4);
    let term_start = format!("{start_yr:04}-02-01");
    let term_end = format!("{:04}-01-31", start_yr + 4);
    let (status, term_status) = if ref_date_ymd > term_end.as_str() {
        ("ended", "ended")
    } else if ref_date_ymd < term_start.as_str() {
        ("suspended", "elected_transition_2027")
    } else {
        ("active", "in_office")
    };
    (start_yr, term_start, term_end, status, term_status)
}

pub fn persist_cgu_emendas_db(
    db: &CivicSqlDb,
    rows: &[CguEmendaRow],
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CguEmendasSyncReport> {
    let mun_rows = db.query_rows(
        "SELECT ibge_code, id, parent_id, name FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )?;
    let mut mun_by_ibge: HashMap<String, (String, Option<String>)> = HashMap::with_capacity(mun_rows.len());
    let mut mun_by_uf_name: HashMap<(String, String), String> = HashMap::with_capacity(mun_rows.len());
    for r in mun_rows {
        let ibge = r.get_string(0)?;
        let tid = r.get_string(1)?;
        let pid = r.get_opt_string(2)?;
        let name = r.get_string(3)?;
        if let Some(ref p) = pid
            && let Some(uf) = p.strip_prefix("br-")
        {
            mun_by_uf_name.insert((uf.to_ascii_uppercase(), normalize_pt_ascii(&name)), tid.clone());
        }
        mun_by_ibge.insert(ibge, (tid, pid));
    }

    let state_by_uf: HashMap<String, String> = db
        .query_rows("SELECT id FROM territories WHERE level = 'state'", &[])?
        .into_iter()
        .filter_map(|r| {
            let sid = r.get_string(0).ok()?;
            let uf = sid.strip_prefix("br-")?.to_ascii_uppercase();
            Some((uf, sid))
        })
        .collect();
    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some();

    let fed_rows = db.query_rows(
        "SELECT m.id, m.holder_name
         FROM mandates m
         JOIN authority_units au ON au.id = m.authority_unit_id
         WHERE m.status = 'active' AND au.scope_level = 'federal'
         ORDER BY CASE
             WHEN m.id LIKE 'mand-sen-%' OR m.id LIKE 'mand-cam-%' THEN 0
             WHEN m.id LIKE 'mand-tse-%' THEN 1
             ELSE 2
         END, m.id ASC",
        &[],
    )?;
    let mut existing_mandates: HashMap<String, String> = HashMap::with_capacity(fed_rows.len());
    for r in fed_rows {
        if let (Ok(id), Ok(name)) = (r.get_string(0), r.get_string(1)) {
            existing_mandates.entry(normalize_pt_ascii(&name)).or_insert(id);
        }
    }

    let now = utc_now_iso();
    let ref_date_ymd = Utc::now().format("%Y-%m-%d").to_string();
    let mut agg_by_tid_year: BTreeMap<(String, i64), CguMunYearAgg> = BTreeMap::new();
    let mut transf_esp_by_tid_year: BTreeMap<(String, i64), CguMunYearAgg> = BTreeMap::new();
    let mut agg_by_tid_total: BTreeMap<String, CguMunTotalAgg> = BTreeMap::new();
    let mut reg_agg_by_tid_year: BTreeMap<(String, i64), CguMunYearAgg> = BTreeMap::new();
    let mut reg_agg_by_tid_total: BTreeMap<String, CguMunTotalAgg> = BTreeMap::new();
    let mut amendments_upserted = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut regional_touched: BTreeSet<String> = BTreeSet::new();

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES ('congresso-br', NULL, 'Congresso Nacional (Câmara e Senado)', 'legislative',
                       'legislative_house', 'federal', 1, 20,
                       '{\"portal\":\"https://www.congressonacional.leg.br\"}', 1, ?1)
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(&now)],
        )?;

        let mut ensured_mandates: HashMap<String, String> = existing_mandates;
        let mut fallback_mandates: HashMap<(String, i64), String> = HashMap::new();

        for r in rows {
            let direct_mun = if r.ibge7.len() == 7 {
                mun_by_ibge.get(&r.ibge7)
            } else {
                None
            };

            let (target_tid, parent_id, is_regional_route): (String, Option<String>, bool) =
                if let Some((mun_tid, pid)) = direct_mun {
                    (mun_tid.clone(), pid.clone(), false)
                } else {
                    let matched_mun = r.regional_uf.as_ref().and_then(|uf| {
                        [r.regional_scope.as_deref(), r.beneficiary_name.as_deref()]
                            .into_iter()
                            .flatten()
                            .find_map(|raw_name| {
                                let cleaned = raw_name
                                    .split(" - ")
                                    .next()
                                    .unwrap_or(raw_name)
                                    .split('/')
                                    .next()
                                    .unwrap_or(raw_name);
                                mun_by_uf_name
                                    .get(&(uf.clone(), normalize_pt_ascii(cleaned)))
                                    .or_else(|| {
                                        mun_by_uf_name
                                            .get(&(uf.clone(), normalize_pt_ascii(raw_name)))
                                    })
                                    .cloned()
                            })
                    });
                    if let Some(mtid) = matched_mun {
                        let st_pid = r
                            .regional_uf
                            .as_ref()
                            .and_then(|uf| state_by_uf.get(uf).cloned());
                        (mtid, st_pid, true)
                    } else if let Some(st_tid) = r
                        .regional_uf
                        .as_ref()
                        .and_then(|uf| state_by_uf.get(uf).cloned())
                    {
                        (st_tid, has_br.then(|| String::from("br")), true)
                    } else if has_br {
                        (String::from("br"), None, true)
                    } else {
                        continue;
                    }
                };

            if is_regional_route {
                regional_touched.insert(target_tid.clone());
                let y_entry = reg_agg_by_tid_year
                    .entry((target_tid.clone(), r.ano))
                    .or_default();
                y_entry.empenhado_cents = y_entry
                    .empenhado_cents
                    .saturating_add(i128::from(r.empenhado_cents));
                y_entry.pago_cents = y_entry
                    .pago_cents
                    .saturating_add(i128::from(r.pago_cents));
                y_entry.count += 1;

                let t_entry = reg_agg_by_tid_total
                    .entry(target_tid.clone())
                    .or_insert(CguMunTotalAgg {
                        empenhado_cents: 0,
                        pago_cents: 0,
                        count: 0,
                        min_year: r.ano,
                        max_year: r.ano,
                    });
                t_entry.empenhado_cents = t_entry
                    .empenhado_cents
                    .saturating_add(i128::from(r.empenhado_cents));
                t_entry.pago_cents = t_entry
                    .pago_cents
                    .saturating_add(i128::from(r.pago_cents));
                t_entry.count += 1;
                t_entry.min_year = t_entry.min_year.min(r.ano);
                t_entry.max_year = t_entry.max_year.max(r.ano);
            } else {
                touched.insert(target_tid.clone());
                let y_entry = agg_by_tid_year
                    .entry((target_tid.clone(), r.ano))
                    .or_default();
                y_entry.empenhado_cents = y_entry
                    .empenhado_cents
                    .saturating_add(i128::from(r.empenhado_cents));
                y_entry.pago_cents = y_entry
                    .pago_cents
                    .saturating_add(i128::from(r.pago_cents));
                y_entry.count += 1;

                if is_cgu_transf_especial(&r.tipo_emenda) {
                    let te_entry = transf_esp_by_tid_year
                        .entry((target_tid.clone(), r.ano))
                        .or_default();
                    te_entry.empenhado_cents = te_entry
                        .empenhado_cents
                        .saturating_add(i128::from(r.empenhado_cents));
                    te_entry.pago_cents = te_entry
                        .pago_cents
                        .saturating_add(i128::from(r.pago_cents));
                    te_entry.count += 1;
                }

                let t_entry = agg_by_tid_total
                    .entry(target_tid.clone())
                    .or_insert(CguMunTotalAgg {
                        empenhado_cents: 0,
                        pago_cents: 0,
                        count: 0,
                        min_year: r.ano,
                        max_year: r.ano,
                    });
                t_entry.empenhado_cents = t_entry
                    .empenhado_cents
                    .saturating_add(i128::from(r.empenhado_cents));
                t_entry.pago_cents = t_entry
                    .pago_cents
                    .saturating_add(i128::from(r.pago_cents));
                t_entry.count += 1;
                t_entry.min_year = t_entry.min_year.min(r.ano);
                t_entry.max_year = t_entry.max_year.max(r.ano);
            }

            if r.ano >= 2022 {
                let norm_auth = normalize_pt_ascii(&r.autor_nome);
                let (leg_start_yr, term_start, term_end, leg_status, leg_term_status) =
                    federal_legislature_for_year(r.ano, &ref_date_ymd);

                let mandate_id = if let Some(existing_id) = ensured_mandates.get(&norm_auth) {
                    existing_id.clone()
                } else if let Some(mid) = fallback_mandates.get(&(norm_auth.clone(), leg_start_yr)) {
                    mid.clone()
                } else {
                    let slug = slugify(&r.autor_codigo);
                    let gab_id = format!("gab-fed-cgu-{slug}");
                    let mid = format!("mand-fed-cgu-{slug}-{leg_start_yr}");
                    tx.execute(
                        "INSERT INTO authority_units (
                            id, parent_unit_id, name, branch, unit_kind, scope_level,
                            can_receive_direct_dispatch, escalation_target_id, sla_days,
                            official_channels_json, active, created_at
                         ) VALUES (?1, 'congresso-br', ?2, 'legislative', 'parliamentary_office', 'federal',
                                   1, 'congresso-br', 20, '{}', 1, ?3)
                         ON CONFLICT DO NOTHING",
                        &[
                            SqlParam::from(&gab_id),
                            SqlParam::from(format!("Gabinete Parlamentar — {} (CGU)", r.autor_nome)),
                            SqlParam::from(&now),
                        ],
                    )?;
                    if let Some(st_tid) = parent_id.as_deref() {
                        tx.execute(
                            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                             VALUES (?1, ?2, 'secondary') ON CONFLICT DO NOTHING",
                            &[SqlParam::from(&gab_id), SqlParam::from(st_tid)],
                        )?;
                    }
                    tx.execute(
                        "INSERT INTO mandates (
                            id, authority_unit_id, legislative_house_id, holder_name,
                            role_title, tse_candidate_sq, party_acronym, term_start,
                            term_end, status, term_status, public_source_url, created_at
                         ) VALUES (?1, ?2, 'congresso-br', ?3, 'Autor de Emenda Parlamentar (CGU)',
                                   ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?10)
                         ON CONFLICT DO NOTHING",
                        &[
                            SqlParam::from(&mid),
                            SqlParam::from(&gab_id),
                            SqlParam::from(&r.autor_nome),
                            SqlParam::from(format!("CGU-{}", r.autor_codigo)),
                            SqlParam::from(&term_start),
                            SqlParam::from(&term_end),
                            SqlParam::from(leg_status),
                            SqlParam::from(leg_term_status),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                    if leg_status == "active" {
                        ensured_mandates.insert(norm_auth.clone(), mid.clone());
                    }
                    fallback_mandates.insert((norm_auth, leg_start_yr), mid.clone());
                    mid
                };

                let alloc = r.empenhado_cents.max(r.pago_cents).max(0);
                let paid = r.pago_cents.max(0);
                let scope_key = if r.ibge7.len() == 7 {
                    r.ibge7.as_str()
                } else {
                    target_tid.as_str()
                };
                let em_id = format!(
                    "emenda-cgu-{}-{}-{}-{}",
                    slugify(&r.codigo_emenda),
                    slugify(scope_key),
                    r.ano,
                    slugify(&r.funcao_codigo)
                );
                let purpose = if is_regional_route {
                    format!(
                        "Emenda {} ({}, função {}, cobertura_regional={}, entidade={}, beneficiario={}) — CGU Portal da Transparência",
                        r.codigo_emenda,
                        r.tipo_emenda,
                        r.funcao_codigo,
                        r.regional_scope.as_deref().unwrap_or(target_tid.as_str()),
                        r.regional_agency.as_deref().unwrap_or("regional"),
                        r.beneficiary_name.as_deref().unwrap_or("beneficiario_regional")
                    )
                } else {
                    format!(
                        "Emenda {} ({}, função {}) — CGU Portal da Transparência",
                        r.codigo_emenda, r.tipo_emenda, r.funcao_codigo
                    )
                };
                tx.execute(
                    "INSERT INTO parliamentary_amendments (
                        id, mandate_id, territory_id, policy_domain_code, facility_id,
                        fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8,
                               'CGU / Portal da Transparência — Emendas Parlamentares (Oficial)', ?9)
                     ON CONFLICT(id) DO UPDATE SET
                        allocated_cents = excluded.allocated_cents,
                        paid_cents = excluded.paid_cents,
                        purpose = excluded.purpose,
                        updated_at = excluded.updated_at",
                    &[
                        SqlParam::from(&em_id),
                        SqlParam::from(&mandate_id),
                        SqlParam::from(&target_tid),
                        SqlParam::from(r.policy_domain_code),
                        SqlParam::Int(r.ano),
                        SqlParam::Int(alloc),
                        SqlParam::Int(paid),
                        SqlParam::from(&purpose),
                        SqlParam::from(&now),
                    ],
                )?;
                amendments_upserted += 1;
            }
        }

        let ind_sql = "INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, reference_period, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'CGU / Portal da Transparência — Emendas Parlamentares', ?6, ?7, ?8)
             ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                metric_value_x10000 = excluded.metric_value_x10000,
                reference_period = excluded.reference_period,
                updated_at = excluded.updated_at";

        for ((tid, fiscal_year), agg) in &agg_by_tid_year {
            indicators_upserted += persist_cgu_agg_metrics(
                tx,
                ind_sql,
                tid,
                *fiscal_year,
                agg,
                "emendas_cgu",
                source_url,
                &now,
            )?;
        }

        for ((tid, fiscal_year), agg) in &transf_esp_by_tid_year {
            indicators_upserted += persist_cgu_agg_metrics(
                tx,
                ind_sql,
                tid,
                *fiscal_year,
                agg,
                "emendas_cgu_transf_especial",
                source_url,
                &now,
            )?;
        }

        for ((tid, fiscal_year), agg) in &reg_agg_by_tid_year {
            indicators_upserted += persist_cgu_agg_metrics(
                tx,
                ind_sql,
                tid,
                *fiscal_year,
                agg,
                "emendas_cgu_regional",
                source_url,
                &now,
            )?;
        }

        for (tid, tot) in &agg_by_tid_total {
            let prov_period = format!("{}..{}", tot.min_year, tot.max_year);
            let meta = ProvenanceMeta {
                source_total_records: Some(tot.count as i64),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: false,
                budget_basis: None,
            };
            let emp_brl = (tot.empenhado_cents as f64) / 100.0;
            let pag_brl = (tot.pago_cents as f64) / 100.0;
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "cgu_emendas_parlamentares",
                "CGU / Portal da Transparência — Emendas Parlamentares (2014–2026)",
                "ingested",
                Some(tot.max_year),
                tot.count as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "{} emendas parlamentares CGU ingeridas em {prov_period} (Empenhado R$ {:.2}, Pago R$ {:.2}).",
                    tot.count, emp_brl, pag_brl
                ),
                &now,
                &meta,
            )?;
        }

        for (tid, tot) in &reg_agg_by_tid_total {
            let prov_period = format!("{}..{}", tot.min_year, tot.max_year);
            let meta = ProvenanceMeta {
                source_total_records: Some(tot.count as i64),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: false,
                budget_basis: None,
            };
            let emp_brl = (tot.empenhado_cents as f64) / 100.0;
            let pag_brl = (tot.pago_cents as f64) / 100.0;
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "cgu_emendas_regionais",
                "CGU / Portal da Transparência — Emendas Regionais / Beneficiário (CODEVASF/DNOCS/DNIT)",
                "ingested",
                Some(tot.max_year),
                tot.count as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "{} emendas regionais/beneficiário CGU roteadas em {prov_period} (Empenhado R$ {:.2}, Pago R$ {:.2}).",
                    tot.count, emp_brl, pag_brl
                ),
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok(CguEmendasSyncReport {
        rows_parsed: rows.len(),
        municipalities_touched: touched.len(),
        regional_territories_touched: regional_touched.len(),
        amendments_upserted,
        indicators_upserted,
        payload_sha256: Some(payload_sha256.to_owned()),
        source_url: source_url.to_owned(),
    })
}

/// Sincroniza o ZIP nacional único de Emendas Parlamentares da CGU (`EmendasParlamentares.zip`).
pub async fn sync_cgu_emendas_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<CguEmendasSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "cgu_emendas");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache CGU Emendas: {e}")))?;
    let zip_path = cache_dir.join("EmendasParlamentares.zip");

    let has_valid = zip_path.is_file() && zip_path.metadata().map(|m| m.len() > 22).unwrap_or(false);
    if !has_valid {
        if !online {
            return Err(StoreError::BadRequest(format!(
                "Modo offline sem dump CGU Emendas em {}",
                zip_path.display()
            )));
        }
        let client = build_http_client(120)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP CGU Emendas: {e}")))?;
        let _ = stream_download_to_cache(&client, &[CGU_EMENDAS_ZIP_URL], &zip_path)
            .await
            .map_err(|e| StoreError::BadRequest(format!("Falha download CGU Emendas: {e}")))?;
    }

    let hash = sha256_file(&zip_path)?;
    let f = File::open(&zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir ZIP CGU Emendas: {e}")))?;
    let mut archive = crate::common::zip::open_zip_archive(f, "CGU Emendas")?;
    let mut csv_bytes = Vec::new();
    archive
        .by_index(0)
        .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP CGU Emendas: {e}")))?
        .read_to_end(&mut csv_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV CGU Emendas: {e}")))?;

    let rows = parse_cgu_emendas_csv(&csv_bytes);
    persist_cgu_emendas_db(db, &rows, &hash, CGU_EMENDAS_ZIP_URL)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::common::hash::sha256_hex;

    #[test]
    fn parses_cgu_emendas_csv_and_persists_amendments_and_indicators() {
        let csv = "\
\"Código da Emenda\";\"Ano da Emenda\";\"Tipo de Emenda\";\"Código do Autor da Emenda\";\"Nome do Autor da Emenda\";\"Código Município IBGE\";\"Código Função\";\"Nome Função\";\"Valor Empenhado\";\"Valor Liquidado\";\"Valor Pago\"
\"202430110001\";\"2024\";\"Emenda Individual\";\"3011\";\"DEP TESTE SILVA\";\"2611606\";\"10\";\"Saúde\";\"500.000,00\";\"400.000,00\";\"350.000,00\"
\"202430110002\";\"2024\";\"Emenda Bancada\";\"3012\";\"BANCADA PE\";\"Sem informação\";\"12\";\"Educação\";\"100.000,00\";\"0,00\";\"0,00\"
";
        let rows = parse_cgu_emendas_csv(csv.as_bytes());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ibge7, "2611606");
        assert_eq!(rows[0].policy_domain_code, "saude");
        assert_eq!(rows[0].empenhado_cents, 50_000_000);
        assert_eq!(rows[0].pago_cents, 35_000_000);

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
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('saude', 'Saude', '10') ON CONFLICT DO NOTHING",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_cgu_emendas_db(&db, &rows, &sha256_hex(csv.as_bytes()), CGU_EMENDAS_ZIP_URL)
            .expect("persist");
        assert_eq!(rep.municipalities_touched, 1);
        assert_eq!(rep.amendments_upserted, 1);
        assert_eq!(rep.indicators_upserted, 3);
    }

    #[test]
    fn cgu_emendas_avoids_municipal_homonym_aggregates_per_year_and_maps_2022_legislature() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('saude', 'Saúde', '10'), ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at) VALUES
                 ('pref-recife', 'Prefeitura do Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z'),
                 ('camara-deputados-br', 'Câmara dos Deputados', 'legislative', 'legislative_house', 'federal', '2026-01-01T00:00:00Z'),
                 ('gab-cam-700', 'Gabinete Dep. Maria Silva', 'legislative', 'parliamentary_office', 'federal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, legislative_house_id, holder_name, role_title, term_start, term_end, status, created_at) VALUES
                 ('mand-mun-homonym', 'pref-recife', NULL, 'JOAO HOMONIMO', 'Prefeito(a)', '2025-01-01', '2028-12-31', 'active', '2026-01-01T00:00:00Z'),
                 ('mand-cam-700', 'gab-cam-700', 'camara-deputados-br', 'MARIA SILVA', 'Deputado(a) Federal', '2023-02-01', '2027-01-31', 'active', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rows = vec![
            CguEmendaRow {
                codigo_emenda: String::from("20180001"),
                ano: 2018,
                tipo_emenda: String::from("Emenda Individual"),
                autor_codigo: String::from("700"),
                autor_nome: String::from("Maria Silva"),
                ibge7: String::from("2611606"),
                funcao_codigo: String::from("10"),
                policy_domain_code: "saude",
                empenhado_cents: 10_000_000,
                pago_cents: 8_000_000,
                regional_uf: None,
                regional_scope: None,
                regional_agency: None,
                beneficiary_name: None,
            },
            CguEmendaRow {
                codigo_emenda: String::from("20220001"),
                ano: 2022,
                tipo_emenda: String::from("Emenda Individual"),
                autor_codigo: String::from("801"),
                autor_nome: String::from("João Homônimo"),
                ibge7: String::from("2611606"),
                funcao_codigo: String::from("12"),
                policy_domain_code: "educacao",
                empenhado_cents: 25_000_000,
                pago_cents: 20_000_000,
                regional_uf: None,
                regional_scope: None,
                regional_agency: None,
                beneficiary_name: None,
            },
            CguEmendaRow {
                codigo_emenda: String::from("20240001"),
                ano: 2024,
                tipo_emenda: String::from("Emenda Individual"),
                autor_codigo: String::from("700"),
                autor_nome: String::from("Maria Silva"),
                ibge7: String::from("2611606"),
                funcao_codigo: String::from("10"),
                policy_domain_code: "saude",
                empenhado_cents: 30_000_000,
                pago_cents: 15_000_000,
                regional_uf: None,
                regional_scope: None,
                regional_agency: None,
                beneficiary_name: None,
            },
        ];

        let rep = persist_cgu_emendas_db(&db, &rows, "sha-cgu-multi", CGU_EMENDAS_ZIP_URL)
            .expect("persist multi");
        assert_eq!(rep.amendments_upserted, 2); // 2022 + 2024
        assert_eq!(rep.indicators_upserted, 9); // 3 metrics x 3 years (2018, 2022, 2024)

        // Municipal homonym must NOT be linked to the 2022 amendment; 2022 mandate gets 2019..2023 dates
        let r2022 = db
            .query_rows(
                "SELECT m.id, m.term_start, m.term_end FROM parliamentary_amendments pa
                 JOIN mandates m ON m.id = pa.mandate_id
                 WHERE pa.fiscal_year = 2022",
                &[],
            )
            .expect("q2022");
        assert_ne!(r2022[0].get_string(0).unwrap(), "mand-mun-homonym");
        assert_eq!(r2022[0].get_string(1).unwrap(), "2019-02-01");
        assert_eq!(r2022[0].get_string(2).unwrap(), "2023-01-31");

        // 2024 amendment matched federal Maria Silva mandate
        let r2024 = db
            .query_rows(
                "SELECT mandate_id FROM parliamentary_amendments WHERE fiscal_year = 2024",
                &[],
            )
            .expect("q2024");
        assert_eq!(r2024[0].get_string(0).unwrap(), "mand-cam-700");

        // Per-year indicators (no collapsing into 2026) with exact checked_cents_to_x10000
        let ind_2018 = db
            .query_rows(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND reference_year = 2018 AND metric_key = 'emendas_cgu_empenhado_brl'",
                &[],
            )
            .expect("ind 2018");
        assert_eq!(ind_2018[0].get_i64(0).unwrap(), 1_000_000_000); // 10_000_000 cents * 100

        // Provenance reference_period must be 2018..2024 and reference_year = 2024
        let prov = db
            .query_rows(
                "SELECT reference_year, reference_period, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'cgu_emendas_parlamentares'",
                &[],
            )
            .expect("prov");
        assert_eq!(prov[0].get_i64(0).unwrap(), 2024);
        assert_eq!(prov[0].get_string(1).unwrap(), "2018..2024");
        assert_eq!(prov[0].get_i64(2).unwrap(), 3);
    }

    #[test]
    fn cgu_emendas_segregates_transferencias_especiais_alongside_totals() {
        let csv = "\
\"Código da Emenda\";\"Ano da Emenda\";\"Tipo de Emenda\";\"Código do Autor da Emenda\";\"Nome do Autor da Emenda\";\"Código Município IBGE\";\"Código Função\";\"Nome Função\";\"Valor Empenhado\";\"Valor Liquidado\";\"Valor Pago\"
\"202430110001\";\"2024\";\"Emenda Individual - Transferências Especiais\";\"3011\";\"DEP PIX\";\"2611606\";\"04\";\"Administração\";\"200.000,00\";\"200.000,00\";\"150.000,00\"
\"202430110002\";\"2024\";\"Emenda Individual\";\"3012\";\"DEP NORMAL\";\"2611606\";\"10\";\"Saúde\";\"300.000,00\";\"300.000,00\";\"100.000,00\"
";
        let rows = parse_cgu_emendas_csv(csv.as_bytes());
        assert_eq!(rows.len(), 2);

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
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('saude', 'Saude', '10'), ('orcamento_integridade_administracao', 'Adm', '04')
                 ON CONFLICT DO NOTHING",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_cgu_emendas_db(&db, &rows, "sha-pix", CGU_EMENDAS_ZIP_URL).expect("persist");
        assert_eq!(rep.indicators_upserted, 6);

        let fetch_val = |key: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND reference_year = 2024 AND metric_key = ?1",
                &[SqlParam::from(key)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        assert_eq!(fetch_val("emendas_cgu_empenhado_brl"), 5_000_000_000);
        assert_eq!(fetch_val("emendas_cgu_count"), 20_000);
        assert_eq!(fetch_val("emendas_cgu_transf_especial_empenhado_brl"), 2_000_000_000);
        assert_eq!(fetch_val("emendas_cgu_transf_especial_pago_brl"), 1_500_000_000);
        assert_eq!(fetch_val("emendas_cgu_transf_especial_count"), 10_000);
    }

    #[test]
    fn routes_regional_codevasf_dnocs_dnit_amendments_without_ibge7() {
        let csv = "\
\"Código da Emenda\";\"Ano da Emenda\";\"Tipo de Emenda\";\"Código do Autor da Emenda\";\"Nome do Autor da Emenda\";\"Código Município IBGE\";\"Município\";\"UF\";\"Localidade do gasto\";\"Órgão\";\"Nome Favorecido\";\"Código Função\";\"Nome Função\";\"Valor Empenhado\";\"Valor Liquidado\";\"Valor Pago\"
\"202450110001\";\"2024\";\"Emenda de Bancada\";\"5011\";\"BANCADA PE\";\"Sem informação\";\"Sem informação\";\"PE\";\"PERNAMBUCO (UF)\";\"CODEVASF - Companhia de Desenvolvimento dos Vales do São Francisco e do Parnaíba\";\"Consórcio Sertão\";\"17\";\"Saneamento\";\"500.000,00\";\"500.000,00\";\"250.000,00\"
\"202450110002\";\"2024\";\"Emenda de Comissão\";\"5012\";\"COMISSAO NORDESTE\";\"Sem informação\";\"Sem informação\";\"Sem informação\";\"NORDESTE\";\"DNOCS - Departamento Nacional de Obras Contra as Secas\";\"DNOCS\";\"17\";\"Saneamento\";\"300.000,00\";\"300.000,00\";\"100.000,00\"
\"202450110003\";\"2024\";\"Emenda Individual\";\"5013\";\"DEP TESTE\";\"Sem informação\";\"Recife\";\"PE\";\"RECIFE - PE\";\"DNIT\";\"Obras Viárias\";\"26\";\"Transporte\";\"150.000,00\";\"150.000,00\";\"150.000,00\"
";
        let rows = parse_cgu_emendas_csv(csv.as_bytes());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].regional_agency.as_deref(), Some("CODEVASF"));
        assert_eq!(rows[1].regional_agency.as_deref(), Some("DNOCS"));
        assert_eq!(rows[2].regional_agency.as_deref(), Some("DNIT"));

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
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('infraestrutura_saneamento_habitacao', 'Infraestrutura', '17'),
                        ('transporte_mobilidade', 'Transporte', '26')
                 ON CONFLICT DO NOTHING",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_cgu_emendas_db(&db, &rows, "sha-regional", CGU_EMENDAS_ZIP_URL).expect("persist");
        assert!(rep.regional_territories_touched >= 3);

        let pe_regional: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe' AND metric_key = 'emendas_cgu_regional_empenhado_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .expect("br-pe regional")
            .get_i64(0)
            .unwrap();
        assert_eq!(pe_regional, 5_000_000_000);

        let br_regional: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'emendas_cgu_regional_empenhado_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .expect("br regional")
            .get_i64(0)
            .unwrap();
        assert_eq!(br_regional, 3_000_000_000);

        let recife_regional: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'emendas_cgu_regional_empenhado_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .expect("br-pe-recife regional")
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_regional, 1_500_000_000);
    }
}
