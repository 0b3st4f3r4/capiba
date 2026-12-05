//! Conector Oficial CGU — Emendas Parlamentares (ZIP Nacional 2014–2026 — Eixo A + Grafo CSR).
//!
//! Baixa o pacote nacional único da CGU (`EmendasParlamentares.zip`), cobre emendas Individuais,
//! de Bancada, Comissão e Relator com chave `Código Município IBGE` (7 dígitos), grava em
//! `parliamentary_amendments` (ciclo recente >= 2022) e agrega `emendas_cgu_empenhado_brl` /
//! `emendas_cgu_pago_brl` em `territory_indicators` com `SHA-256` verificável.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};

use crate::common::bairro_match::slugify;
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CguEmendasSyncReport {
    pub rows_parsed: usize,
    pub municipalities_touched: usize,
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
        let ibge7 = digits_only(&get(i_ibge).unwrap_or_default());
        if ibge7.len() != 7 {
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
        let tipo_emenda = get(i_tipo).unwrap_or_else(|| String::from("Emenda Parlamentar"));
        let policy_domain_code = map_loa_func_code_to_domain(&funcao_codigo, &func_name);

        out.push(CguEmendaRow {
            codigo_emenda,
            ano,
            tipo_emenda,
            autor_codigo,
            autor_nome,
            ibge7,
            funcao_codigo,
            policy_domain_code,
            empenhado_cents,
            pago_cents,
        });
    }
    out
}

pub fn persist_cgu_emendas_db(
    db: &CivicSqlDb,
    rows: &[CguEmendaRow],
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CguEmendasSyncReport> {
    let mun_by_ibge: HashMap<String, (String, Option<String>)> = db
        .query_rows(
            "SELECT ibge_code, id, parent_id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, (r.get_string(1)?, r.get_opt_string(2)?))))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let existing_mandates: HashMap<String, String> = db
        .query_rows("SELECT id, holder_name FROM mandates WHERE status = 'active'", &[])?
        .into_iter()
        .filter_map(|r| {
            let id = r.get_string(0).ok()?;
            let name = r.get_string(1).ok()?;
            Some((normalize_pt_ascii(&name), id))
        })
        .collect();

    let now = utc_now_iso();
    let mut agg_by_tid: HashMap<String, (i64, i64, usize)> = HashMap::new();
    let mut amendments_upserted = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut touched: BTreeSet<String> = BTreeSet::new();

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

        for r in rows {
            let Some((mun_tid, parent_id)) = mun_by_ibge.get(&r.ibge7) else {
                continue;
            };
            touched.insert(mun_tid.clone());
            let entry = agg_by_tid.entry(mun_tid.clone()).or_insert((0, 0, 0));
            entry.0 = entry.0.saturating_add(r.empenhado_cents);
            entry.1 = entry.1.saturating_add(r.pago_cents);
            entry.2 += 1;

            if r.ano >= 2022 {
                let norm_auth = normalize_pt_ascii(&r.autor_nome);
                let mandate_id = if let Some(existing_id) = ensured_mandates.get(&norm_auth) {
                    existing_id.clone()
                } else {
                    let slug = slugify(&r.autor_codigo);
                    let gab_id = format!("gab-fed-cgu-{slug}");
                    let mid = format!("mand-fed-cgu-{slug}");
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
                    if let Some(st_tid) = parent_id {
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
                            term_end, status, public_source_url, created_at
                         ) VALUES (?1, ?2, 'congresso-br', ?3, 'Autor de Emenda Parlamentar (CGU)',
                                   ?4, NULL, '2023-02-01', '2027-01-31', 'active', ?5, ?6)
                         ON CONFLICT DO NOTHING",
                        &[
                            SqlParam::from(&mid),
                            SqlParam::from(&gab_id),
                            SqlParam::from(&r.autor_nome),
                            SqlParam::from(format!("CGU-{}", r.autor_codigo)),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                    ensured_mandates.insert(norm_auth, mid.clone());
                    mid
                };

                let alloc = r.empenhado_cents.max(r.pago_cents).max(0);
                let paid = r.pago_cents.max(0);
                let em_id = format!(
                    "emenda-cgu-{}-{}-{}-{}",
                    slugify(&r.codigo_emenda),
                    r.ibge7,
                    r.ano,
                    slugify(&r.funcao_codigo)
                );
                let purpose = format!(
                    "Emenda {} ({}, função {}) — CGU Portal da Transparência",
                    r.codigo_emenda, r.tipo_emenda, r.funcao_codigo
                );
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
                        SqlParam::from(mun_tid),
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
                source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 2026, 'CGU / Portal da Transparência — Emendas Parlamentares', ?5, ?6)
             ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                metric_value_x10000 = excluded.metric_value_x10000,
                updated_at = excluded.updated_at";

        for (tid, (emp_cents, pag_cents, cnt)) in &agg_by_tid {
            let emp_brl = (*emp_cents as f64) / 100.0;
            let pag_brl = (*pag_cents as f64) / 100.0;
            for (key, val, unit) in [
                ("emendas_cgu_empenhado_brl", emp_brl, "BRL"),
                ("emendas_cgu_pago_brl", pag_brl, "BRL"),
                ("emendas_cgu_count", *cnt as f64, "emendas"),
            ] {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(key),
                        SqlParam::Int(crate::common::scale_metric_x10000(val)),
                        SqlParam::from(unit),
                        SqlParam::from(source_url),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            upsert_data_provenance_db(
                tx,
                tid,
                "A",
                "cgu_emendas_parlamentares",
                "CGU / Portal da Transparência — Emendas Parlamentares (2014–2026)",
                "ingested",
                Some(2026),
                *cnt as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "{cnt} emendas parlamentares CGU ingeridas (Empenhado R$ {:.2}, Pago R$ {:.2}).",
                    emp_brl, pag_brl
                ),
                &now,
            )?;
        }

        Ok(())
    })?;

    Ok(CguEmendasSyncReport {
        rows_parsed: rows.len(),
        municipalities_touched: touched.len(),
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
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| StoreError::BadRequest(format!("ZIP CGU Emendas inválido: {e}")))?;
    let mut csv_bytes = Vec::new();
    archive
        .by_index(0)
        .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP CGU Emendas: {e}")))?
        .read_to_end(&mut csv_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV CGU Emendas: {e}")))?;

    let rows = parse_cgu_emendas_csv(&csv_bytes);
    persist_cgu_emendas_db(db, &rows, &hash, CGU_EMENDAS_ZIP_URL)
}

#[cfg(test)]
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
}
