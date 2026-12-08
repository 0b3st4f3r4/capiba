//! Enriquecimento completo sob demanda por município brasileiro (6 Eixos Oficiais —
//! Política Zero Dado Sintético em Produção).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde_json::json;

use crate::common::neighborhood_match::slugify;
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};
use crate::connectors::cnes::fetch_cnes_public_facilities;
use crate::connectors::ibge::{
    MunDivisions, fetch_ibge_censo2022_ages, load_or_fetch_city_divisions,
};
use crate::connectors::siconfi::fetch_siconfi_loa;
use crate::national::orchestrator::{StateDef, extract_municipality_geojson_from_state};

#[derive(Debug, Clone)]
pub struct EnrichCityParams<'a> {
    pub mun_tid: &'a str,
    pub ibge_code: &'a str,
    pub city_name: &'a str,
    pub st: &'a StateDef,
    pub center_lat: f64,
    pub center_lon: f64,
    pub population: f64,
    pub households: f64,
    pub online: bool,
    pub static_dir: &'a Path,
    pub preloaded_divisions: Option<&'a MunDivisions>,
}

#[derive(Debug, Clone)]
pub struct EnrichCityResult {
    pub subregions_count: usize,
    pub neighborhoods_count: usize,
    pub indicators_count: usize,
    pub facilities_count: usize,
    pub authorities_count: usize,
    pub orgs_count: usize,
    pub mandates_count: usize,
    pub loa_rows_count: usize,
    pub contracts_count: usize,
    pub siconfi_live: bool,
    pub cnes_live_count: usize,
    pub geojson_path: String,
}

pub fn is_rural_locality_name(name: &str) -> bool {
    let norm = normalize_pt_ascii(name);
    [
        "zona rural",
        "rural",
        "povoado",
        "sitio ",
        "sitio",
        "fazenda",
        "assentamento",
        "quilombo",
        "aldeia",
        "comunidade rural",
        "vila rural",
        "engenho",
        "distrito rural",
    ]
    .iter()
    .any(|kw| norm == *kw || norm.contains(kw))
}

/// Verifica se o município já passou pela auditoria oficial de proveniência (incluindo Emendas TransfereGov).
pub fn municipality_has_full_detail_db(db: &impl SqlExec, mun_tid: &str) -> StoreResult<bool> {
    let has_prov = db
        .query_opt(
            "SELECT EXISTS(
                SELECT 1 FROM territory_data_provenance
                WHERE territory_id = ?1
                  AND source_code = 'parliamentary_amendments'
                  AND status != 'connector_pending'
             )",
            &[SqlParam::from(mun_tid)],
        )?
        .map(|r| r.get_bool(0))
        .transpose()?
        .unwrap_or(false);
    Ok(has_prov)
}

/// Wrapper compatível SQLite para `municipality_has_full_detail_db`.
#[cfg(feature = "sqlite")]
pub fn municipality_has_full_detail(conn: &Connection, mun_tid: &str) -> StoreResult<bool> {
    municipality_has_full_detail_db(&SqliteConnRef(conn), mun_tid)
}

/// Registra um conector como `connector_pending` apenas se o município ainda não possuir
/// registro definitivo (`ingested`, `measured_zero`, `inapplicable` ou `entity_omission_verified`),
/// evitando que reexecuções parciais de `city_detail` sobrescrevam ingestões batch concluídas.
#[allow(clippy::too_many_arguments)]
pub fn upsert_pending_if_untracked_db(
    db: &impl SqlExec,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    source_url: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<()> {
    let existing_status: Option<String> = db
        .query_opt(
            "SELECT status FROM territory_data_provenance
             WHERE territory_id = ?1 AND source_code = ?2",
            &[SqlParam::from(territory_id), SqlParam::from(source_code)],
        )?
        .map(|r| r.get_string(0))
        .transpose()?;

    if matches!(
        existing_status.as_deref(),
        Some("ingested" | "measured_zero" | "inapplicable" | "entity_omission_verified")
    ) {
        return Ok(());
    }

    upsert_data_provenance_db(
        db,
        territory_id,
        axis_code,
        source_code,
        source_label,
        "connector_pending",
        None,
        0,
        source_url,
        None,
        detail,
        checked_at,
    )
}

/// Wrapper compatível SQLite para `upsert_pending_if_untracked_db`.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn upsert_pending_if_untracked(
    conn: &Connection,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    source_url: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<()> {
    upsert_pending_if_untracked_db(
        &SqliteConnRef(conn),
        territory_id,
        axis_code,
        source_code,
        source_label,
        source_url,
        detail,
        checked_at,
    )
}

/// Enriquece qualquer município brasileiro sob a política **Zero Dado Sintético em Produção**:
/// ingere exclusivamente fontes oficiais primárias (IBGE Localidades/Malhas/Censo 2022, SICONFI,
/// CNES/DataSUS, PNCP) e registra em `territory_data_provenance` o status auditável de todos os
/// 6 eixos (`ingested`, `measured_zero`, `inapplicable`, `entity_omission_verified`, `connector_pending`, `source_unavailable`).
#[cfg(feature = "sqlite")]
pub async fn enrich_municipality_full_detail(
    db_path: &Path,
    params_in: &EnrichCityParams<'_>,
) -> StoreResult<EnrichCityResult> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    enrich_municipality_full_detail_db(&db, params_in).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `enrich_municipality_full_detail`.
pub async fn enrich_municipality_full_detail_db(
    db: &CivicSqlDb,
    params_in: &EnrichCityParams<'_>,
) -> StoreResult<EnrichCityResult> {
    let mun_tid = params_in.mun_tid;
    let st = params_in.st;
    let uf_low = st.uf.to_lowercase();
    let city_slug = slugify(params_in.city_name);
    let prefix = format!("{uf_low}-{city_slug}");

    // 1. Coleta concorrente exclusiva de fontes oficiais primárias
    let divisions = if let Some(d) = params_in.preloaded_divisions {
        d.clone()
    } else {
        load_or_fetch_city_divisions(params_in.static_dir, params_in.ibge_code, params_in.online)
            .await
    };
    let (censo_ages_out, cnes_out, siconfi_out, pncp_out, emendas_out, outcomes_out) = tokio::join!(
        fetch_ibge_censo2022_ages(params_in.ibge_code, params_in.online),
        fetch_cnes_public_facilities(params_in.ibge_code, params_in.online),
        fetch_siconfi_loa(params_in.ibge_code, params_in.online),
        crate::connectors::pncp::fetch_city_pncp_contracts_with_pop(
            params_in.ibge_code,
            params_in.city_name,
            st.uf,
            Some(params_in.population),
            params_in.online,
        ),
        crate::connectors::amendments::fetch_transferegov_emendas_for_city(params_in.city_name, st.uf, params_in.online),
        crate::connectors::outcomes::fetch_city_outcomes(params_in.ibge_code, params_in.online),
    );

    // 2. Polígono oficial real do município extraído da malha estadual IBGE (ZERO grade sintética!)
    // Preserva malhas intraurbanas multi-polígono já sincronizadas pelo GPKG do IBGE (>= 2 features).
    let mun_dir = params_in.static_dir.join("municipalities");
    let _ = std::fs::create_dir_all(&mun_dir);
    let geo_file = mun_dir.join(format!("{mun_tid}.geojson"));
    let has_multipoly_already = std::fs::read_to_string(&geo_file)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v.get("features").and_then(|f| f.as_array()).map(|a| a.len()))
        .is_some_and(|n| n >= 2);
    let has_official_poly = if has_multipoly_already {
        true
    } else {
        let official_poly = extract_municipality_geojson_from_state(
            params_in.static_dir,
            st.uf,
            params_in.ibge_code,
            mun_tid,
            params_in.city_name,
        );
        if let Some(ref poly) = official_poly {
            if let Ok(txt) = serde_json::to_string_pretty(poly) {
                let _ = std::fs::write(&geo_file, txt);
            }
            true
        } else {
            false
        }
    };

    let now = utc_now_iso();

    // A. Eixo E — Cascata Territorial 100% Oficial do IBGE (distritos/subdistritos oficiais + bairros/localidades reais CNES)
    let mut subregions_count = 0_usize;
    let mut neighborhoods_count = 0_usize;
    let mut nb_by_norm: HashMap<String, String> = HashMap::new();
    let mut seen_nb: BTreeSet<String> = BTreeSet::new();
    let mut dist_by_norm: HashMap<String, String> = HashMap::new();
    let mut seat_dist_id: Option<String> = None;
    let city_norm = normalize_pt_ascii(params_in.city_name);
    let mut cnes_live_count = 0_usize;
    let mut indicators_count = 0_usize;
    let mut loa_rows_count = 0_usize;
    let siconfi_live = matches!(siconfi_out, OfficialFetchOutcome::Ingested { .. });
    let mut contracts_count = 0_usize;

    db.in_transaction(|tx| -> StoreResult<()> {
        let upsert_terr_sql = "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                parent_id = EXCLUDED.parent_id,
                name = EXCLUDED.name,
                ibge_code = COALESCE(EXCLUDED.ibge_code, territories.ibge_code),
                metadata_json = EXCLUDED.metadata_json";
        let geo_rel = format!("data/static/states/br-{uf_low}.geojson#{}", params_in.ibge_code);

        // Distritos / Subdistritos oficiais reais do IBGE (apenas quando existem >= 2 divisões oficiais)
        let official_pool: &[(&str, &[(String, String)])] = &[
            ("subdistrito", &divisions.subdistricts),
            ("distrito", &divisions.districts),
        ];
        if let Some((kind_label, pool)) = official_pool.iter().find(|(_, p)| p.len() >= 2) {
            if pool.len() <= 12 {
                // Insere cada distrito/subdistrito oficial diretamente como `rpa_or_district`
                for (ocode, oname) in *pool {
                    let sub_id = format!("{mun_tid}-dist-{}", slugify(oname));
                    let oname_norm = normalize_pt_ascii(oname);
                    let is_seat = oname_norm == city_norm;
                    let zone_kind = if *kind_label == "distrito" && !is_seat {
                        "rural"
                    } else if is_seat {
                        "mixed"
                    } else {
                        "urban"
                    };
                    let meta_json = json!({
                        "uf": st.uf,
                        "short_name": oname,
                        "ibge_division_kind": kind_label,
                        "is_seat_district": is_seat,
                        "zone_kind": zone_kind,
                        "source": "IBGE Localidades (Oficial)"
                    })
                    .to_string();
                    tx.execute(
                        upsert_terr_sql,
                        &[
                            SqlParam::from(sub_id.as_str()),
                            SqlParam::from(mun_tid),
                            SqlParam::from("rpa_or_district"),
                            SqlParam::from(oname.as_str()),
                            SqlParam::from(ocode.as_str()),
                            SqlParam::from(geo_rel.as_str()),
                            SqlParam::Float(params_in.center_lat),
                            SqlParam::Float(params_in.center_lon),
                            SqlParam::from(meta_json.as_str()),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                    if !oname_norm.is_empty() {
                        dist_by_norm.insert(oname_norm, sub_id.clone());
                    }
                    if is_seat {
                        seat_dist_id = Some(sub_id);
                    }
                    subregions_count += 1;
                }
            } else {
                // Cidades com dezenas de distritos/subdistritos (ex.: SP 96 distritos, SSA 22 subdistritos) ->
                // grava TODOS como bairros/divisões oficiais filhos do município sem inventar macroregiões!
                for (ocode, oname) in *pool {
                    let norm = normalize_pt_ascii(oname);
                    if norm.is_empty() || !seen_nb.insert(norm.clone()) {
                        continue;
                    }
                    let nid = format!("{mun_tid}-ibge-{}", slugify(oname));
                    let zone_kind = if is_rural_locality_name(oname) {
                        "rural"
                    } else {
                        "urban"
                    };
                    let meta_json = json!({
                        "uf": st.uf,
                        "ibge_division_kind": kind_label,
                        "zone_kind": zone_kind,
                        "source": "IBGE Localidades (Oficial)"
                    })
                    .to_string();
                    tx.execute(
                        upsert_terr_sql,
                        &[
                            SqlParam::from(nid.as_str()),
                            SqlParam::from(mun_tid),
                            SqlParam::from("neighborhood"),
                            SqlParam::from(oname.as_str()),
                            SqlParam::from(ocode.as_str()),
                            SqlParam::from(geo_rel.as_str()),
                            SqlParam::Float(params_in.center_lat),
                            SqlParam::Float(params_in.center_lon),
                            SqlParam::from(meta_json.as_str()),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                    nb_by_norm.insert(norm, nid);
                    neighborhoods_count += 1;
                }
            }
        }

        // Bairros e localidades rurais reais reportados no CNES/DataSUS
        if let OfficialFetchOutcome::Ingested { ref items, .. } = cnes_out {
            for cf in items {
                let Some(ref bname) = cf.neighborhood else {
                    continue;
                };
                let norm = normalize_pt_ascii(bname);
                if norm.len() < 2 {
                    continue;
                }
                if let Some(dist_id) = dist_by_norm.get(&norm) {
                    nb_by_norm.entry(norm).or_insert_with(|| dist_id.clone());
                    continue;
                }
                if !seen_nb.insert(norm.clone()) {
                    continue;
                }
                let is_rural = is_rural_locality_name(bname);
                let matched_dist = dist_by_norm
                    .iter()
                    .find(|(dnorm, _)| dnorm.len() >= 4 && norm.contains(dnorm.as_str()))
                    .map(|(_, did)| did.clone());
                let parent_tid = matched_dist
                    .or_else(|| if !is_rural { seat_dist_id.clone() } else { None })
                    .unwrap_or_else(|| mun_tid.to_owned());
                let zone_kind = if is_rural { "rural" } else { "urban" };
                let nid = format!("{mun_tid}-b-{}", slugify(bname));
                let meta_json = json!({
                    "uf": st.uf,
                    "zone_kind": zone_kind,
                    "source": if is_rural {
                        "CNES / DataSUS (Localidade Rural Oficial)"
                    } else {
                        "CNES / DataSUS (Bairro Oficial)"
                    }
                })
                .to_string();
                tx.execute(
                    upsert_terr_sql,
                    &[
                        SqlParam::from(nid.as_str()),
                        SqlParam::from(parent_tid.as_str()),
                        SqlParam::from("neighborhood"),
                        SqlParam::from(bname.as_str()),
                        SqlParam::Null,
                        SqlParam::from(geo_rel.as_str()),
                        SqlParam::Float(cf.lat.unwrap_or(params_in.center_lat)),
                        SqlParam::Float(cf.lon.unwrap_or(params_in.center_lon)),
                        SqlParam::from(meta_json.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                nb_by_norm.insert(norm, nid);
                neighborhoods_count += 1;
            }
        }

        // Resolve unidades setoriais existentes (municipais e estaduais)
        let pref_id = format!("prefeitura-{prefix}");
        let sec_educ = format!("sec-educ-{prefix}");
        let sec_saude = format!("sec-saude-{prefix}");
        let sec_suas = format!("sec-suas-{prefix}");
        let sec_cult = format!("sec-cult-{prefix}");
        let sec_infra = format!("sec-infra-{prefix}");
        let sec_mob = format!("sec-mob-{prefix}");
        let sec_seg = format!("sec-seg-{prefix}");
        let sec_amb = format!("sec-amb-{prefix}");
        let sec_plan = format!("sec-plan-{prefix}");
        let ses_uf = [format!("ses-{uf_low}"), format!("sec-saude-{uf_low}")]
            .into_iter()
            .find(|cand| {
                tx.query_opt(
                    "SELECT 1 FROM authority_units WHERE id = ?1",
                    &[SqlParam::from(cand.as_str())],
                )
                .ok()
                .flatten()
                .is_some()
            })
            .unwrap_or_else(|| sec_saude.clone());

        let auth_for_domain = |dom: &str| -> &str {
            match dom {
                "educacao" => sec_educ.as_str(),
                "saude" => sec_saude.as_str(),
                "assistencia_social" | "infancia_juventude" => sec_suas.as_str(),
                "cultura_esporte_lazer" => sec_cult.as_str(),
                "infraestrutura_saneamento_habitacao" => sec_infra.as_str(),
                "mobilidade_transporte" => sec_mob.as_str(),
                "seguranca_ordem_publica" => sec_seg.as_str(),
                "meio_ambiente_defesa_civil" => sec_amb.as_str(),
                "orcamento_integridade_administracao" => sec_plan.as_str(),
                _ => pref_id.as_str(),
            }
        };

        // B. Eixo B — Equipamentos Públicos REAIS (CNES/DataSUS; zero equipamentos sintéticos!)
        if let OfficialFetchOutcome::Ingested { ref items, .. } = cnes_out {
            let upsert_fac_sql = "INSERT INTO public_facilities (
                    id, territory_id, facility_type, managing_sphere, policy_domain_code,
                    managing_authority_id, name, address, lat, lon, source_name, external_id,
                    metadata_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 'saude', ?5, ?6, ?7, ?8, ?9,
                           'CNES / DataSUS Ministério da Saúde (API Oficial)', ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                    territory_id = EXCLUDED.territory_id,
                    name = EXCLUDED.name,
                    address = EXCLUDED.address,
                    lat = EXCLUDED.lat,
                    lon = EXCLUDED.lon,
                    updated_at = EXCLUDED.updated_at";
            for cf in items {
                let terr_id = cf
                    .neighborhood
                    .as_deref()
                    .and_then(|b| nb_by_norm.get(&normalize_pt_ascii(b)).map(String::as_str))
                    .unwrap_or(mun_tid);
                let fid = format!("fac-{prefix}-cnes-{}", cf.cnes_code);
                let managing_auth = if cf.managing_sphere == "state" {
                    ses_uf.as_str()
                } else {
                    sec_saude.as_str()
                };
                let meta_json = json!({"cnes": cf.cnes_code, "official": true}).to_string();
                tx.execute(
                    upsert_fac_sql,
                    &[
                        SqlParam::from(fid.as_str()),
                        SqlParam::from(terr_id),
                        SqlParam::from(cf.facility_type),
                        SqlParam::from(cf.managing_sphere),
                        SqlParam::from(managing_auth),
                        SqlParam::from(cf.name.as_str()),
                        SqlParam::from(cf.address.as_str()),
                        SqlParam::Float(cf.lat.unwrap_or(params_in.center_lat)),
                        SqlParam::Float(cf.lon.unwrap_or(params_in.center_lon)),
                        SqlParam::from(cf.cnes_code.as_str()),
                        SqlParam::from(meta_json.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                cnes_live_count += 1;
            }
        }

        // C. Eixo C — Indicadores REAIS do Censo 2022 (0–17 e 0–3 exatos via IBGE 9514; nunca estimados!)
        if let OfficialFetchOutcome::Ingested {
            ref items,
            ref source_url,
            ..
        } = censo_ages_out
        {
            let upsert_ind_sql = "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year,
                    source_name, source_url, updated_at
                 ) VALUES (?1, ?2, ?3, 'hab', 2022, 'IBGE Censo Demográfico 2022 (Tabela 9514 Oficial)', ?4, ?5)
                 ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                    metric_value_x10000 = EXCLUDED.metric_value_x10000,
                    updated_at = EXCLUDED.updated_at";
            tx.execute(
                upsert_ind_sql,
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from("populacao_0_17"),
                    SqlParam::Int(crate::common::scale_metric_x10000(items.pop_0_17)),
                    SqlParam::from(source_url.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            tx.execute(
                upsert_ind_sql,
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from("populacao_0_3"),
                    SqlParam::Int(crate::common::scale_metric_x10000(items.pop_0_3)),
                    SqlParam::from(source_url.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            indicators_count += 2;
        }
        if let OfficialFetchOutcome::Ingested { ref items, .. } = outcomes_out {
            indicators_count +=
                crate::connectors::outcomes::persist_city_outcomes_db(tx, mun_tid, items, &now)?;
        }

        // D. Eixo A — Execução Orçamentária LOA REAL do Tesouro Nacional (SICONFI; zero estimativa!)
        if let OfficialFetchOutcome::Ingested {
            ref items,
            ref source_url,
            ..
        } = siconfi_out
        {
            let upsert_loa_sql = "INSERT INTO budget_execution_loa (
                    territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                    loa_function_code, authorized_cents, committed_cents, liquidated_cents,
                    paid_cents, source_name, source_url, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                           'Tesouro Nacional — SICONFI (DCA-Anexo I-E Oficial)', ?10, ?11)
                 ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
                    authority_unit_id = EXCLUDED.authority_unit_id,
                    loa_function_code = EXCLUDED.loa_function_code,
                    authorized_cents = EXCLUDED.authorized_cents,
                    committed_cents = EXCLUDED.committed_cents,
                    liquidated_cents = EXCLUDED.liquidated_cents,
                    paid_cents = EXCLUDED.paid_cents,
                    updated_at = EXCLUDED.updated_at";
            for l in items {
                tx.execute(
                    upsert_loa_sql,
                    &[
                        SqlParam::from(mun_tid),
                        SqlParam::from(auth_for_domain(l.policy_domain_code)),
                        SqlParam::from(l.policy_domain_code),
                        SqlParam::Int(l.fiscal_year),
                        SqlParam::from(l.loa_function_code),
                        SqlParam::Int(l.authorized_cents),
                        SqlParam::Int(l.committed_cents),
                        SqlParam::Int(l.liquidated_cents),
                        SqlParam::Int(l.paid_cents),
                        SqlParam::from(source_url.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                loa_rows_count += 1;
            }
        }

        // E. Eixo A — Contratos Públicos REAIS do PNCP (janelas <= 365 dias + cnpjOrgao oficial, zero sintético!)
        if let OfficialFetchOutcome::Ingested {
            ref items,
            ref source_url,
            ..
        } = pncp_out
        {
            let (_contractors_n, contracts_n) =
                crate::connectors::pncp::persist_city_pncp_contracts_db(
                    tx,
                    mun_tid,
                    items,
                    source_url,
                    &now,
                )?;
            contracts_count = contracts_n;
        }

        // E.2. Eixo A — Emendas Parlamentares REAIS (TransfereGov / MGI — Transferências Especiais 2023–2025)
        let mut amendments_count = 0_usize;
        if let OfficialFetchOutcome::Ingested { ref items, .. } = emendas_out {
            amendments_count =
                crate::connectors::amendments::persist_transferegov_emendas_db(
                    tx,
                    mun_tid,
                    st.uf,
                    items,
                    &now,
                )?;
        }
        let _ = amendments_count;

        // F. Registro Completo e Auditável de Proveniência em `territory_data_provenance` (6 Eixos A..F)
        record_outcome_provenance_db(
            tx,
            mun_tid,
            "A",
            "siconfi_loa",
            "Tesouro Nacional — SICONFI (LOA DCA-Anexo I-E)",
            &siconfi_out,
            |v| v.len() as i64,
            &now,
        )?;
        record_outcome_provenance_db(
            tx,
            mun_tid,
            "A",
            "pncp_contracts",
            "PNCP — Contratos Públicos Oficiais (Lei 14.133/2021)",
            &pncp_out,
            |v| v.len() as i64,
            &now,
        )?;
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "A",
            "rfb_qsa",
            "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
            Some("https://dados.gov.br/dados/conjuntos-dados/cadastro-nacional-da-pessoa-juridica---cnpj"),
            "Fase 2: conector batch filtrado pelos CNPJs contratados/OSCs do município.",
            &now,
        )?;
        record_outcome_provenance_db(
            tx,
            mun_tid,
            "A",
            "parliamentary_amendments",
            "Emendas Parlamentares Reais (TransfereGov/MGI — Transferências Especiais)",
            &emendas_out,
            |v| v.len() as i64,
            &now,
        )?;

        record_outcome_provenance_db(
            tx,
            mun_tid,
            "B",
            "cnes_datasus",
            "Ministério da Saúde — CNES/DataSUS (Estabelecimentos Públicos SUS)",
            &cnes_out,
            |v| v.len() as i64,
            &now,
        )?;
        for (code, label, url, note) in [
            (
                "inep_censo_escolar",
                "INEP/MEC — Censo Escolar (Escolas e Creches Públicas)",
                "https://www.gov.br/inep/pt-br/acesso-a-informacao/dados-abertos/microdados/censo-escolar",
                "Conector batch CSV oficial do INEP por município (--sync-inep / --import-inep).",
            ),
            (
                "censo_suas_mds",
                "MDS/SAGI — Censo SUAS (CRAS, CREAS e Centros Pop)",
                "https://aplicacoes.mds.gov.br/sagirmps/ferramentas/nucleo/grupo.php?id_grupo=68",
                "Conector batch CadSUAS oficial por município (--sync-suas).",
            ),
            (
                "sipia_conselhos_tutelares",
                "MDHC — SIPIA / Cadastro Nacional de Conselhos Tutelares",
                "https://sipia.mdh.gov.br/",
                "Endereços, contatos e jurisdições reais dos Conselhos Tutelares (--sync-sipia).",
            ),
            (
                "mapa_oscs_ipea",
                "IPEA — Mapa das Organizações da Sociedade Civil (OSCs)",
                "https://mapaosc.ipea.gov.br/",
                "Base oficial de OSCs ativas por município e área de atuação (--sync-oscs).",
            ),
            (
                "mapas_culturais",
                "MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)",
                "https://mapas.cultura.gov.br/api/space/find",
                "Equipamentos públicos culturais e esportivos municipais (--sync-mapas-culturais).",
            ),
        ] {
            upsert_pending_if_untracked_db(
                tx,
                mun_tid,
                "B",
                code,
                label,
                Some(url),
                note,
                &now,
            )?;
        }

        // Eixo C — Socioeconômico (verifica o que já está no DB de Censo 2022 em lote + resultado 9514)
        let censo_base_cnt: i64 = tx
            .query_opt(
                "SELECT COUNT(*) FROM territory_indicators
                 WHERE territory_id = ?1
                   AND metric_key IN ('populacao_total', 'domicilios_ocupados', 'saneamento_adequado_pct', 'taxa_alfabetizacao_pct')",
                &[SqlParam::from(mun_tid)],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        upsert_data_provenance_db(
            tx,
            mun_tid,
            "C",
            "ibge_censo2022_pop",
            "IBGE Censo 2022 (População, Domicílios, Saneamento e Alfabetização)",
            if censo_base_cnt > 0 {
                "ingested"
            } else {
                "source_unavailable"
            },
            Some(2022),
            censo_base_cnt,
            Some("https://servicodados.ibge.gov.br/api/v3/agregados/4714"),
            None,
            &format!("{censo_base_cnt} métricas oficiais do Censo 2022 gravadas para o município."),
            &now,
        )?;
        record_outcome_provenance_db(
            tx,
            mun_tid,
            "C",
            "ibge_censo2022_detalhado",
            "IBGE Censo 2022 (População 0–17 e 0–3 anos exatas — Tabela 9514)",
            &censo_ages_out,
            |_| 2,
            &now,
        )?;
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "C",
            "ibge_censo2022_renda_setores",
            "IBGE Censo 2022 — Renda Domiciliar e Agregados por Setor Censitário/Bairro",
            Some("https://www.ibge.gov.br/estatisticas/sociais/populacao/22827-censo-demografico-2022.html"),
            "Fase 2: ingestão batch do universo por setores censitários/bairros por UF.",
            &now,
        )?;
        record_outcome_provenance_db(
            tx,
            mun_tid,
            "C",
            "inep_ideb_snis_sim",
            "Resultados Reais — IDEB 2023 (INEP), Mortalidade Infantil 2022 (SIM) e PIB per capita (IBGE)",
            &outcomes_out,
            |m| m.populated_count() as i64,
            &now,
        )?;

        // Eixo D — Representação Política TSE (3 Esferas)
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "D",
            "tse_eleicoes_2024_municipal",
            "TSE Dados Abertos — Eleições 2024 (Prefeito e Vereadores por Zona/Bairro)",
            Some("https://dadosabertos.tse.jus.br/"),
            "Fase 2: parser batch CSV/ZIP oficial do TSE por UF (zero mandatos sintéticos).",
            &now,
        )?;
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "D",
            "tse_eleicoes_2022_est_fed",
            "TSE Dados Abertos — Eleições 2022 (Governador, Deputados e Senadores no Município)",
            Some("https://dadosabertos.tse.jus.br/"),
            "Fase 2: votação real estadual e federal por município para cruzar com emendas.",
            &now,
        )?;

        // Eixo E — Geometria Oficial
        upsert_data_provenance_db(
            tx,
            mun_tid,
            "E",
            "ibge_malhas_municipais",
            "IBGE Malhas Territoriais v3 + Localidades (Município e Distritos/Subdistritos)",
            if has_official_poly {
                "ingested"
            } else {
                "source_unavailable"
            },
            Some(2022),
            (1 + subregions_count + neighborhoods_count) as i64,
            Some("https://servicodados.ibge.gov.br/api/v3/malhas"),
            None,
            &format!(
                "Polígono oficial IBGE: {}. Distritos/subdistritos oficiais: {}. Bairros oficiais: {}.",
                if has_official_poly { "sim" } else { "pendente" },
                subregions_count,
                neighborhoods_count
            ),
            &now,
        )?;
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "E",
            "ibge_malhas_bairros_setores",
            "IBGE Malhas de Bairros (~1.150 cidades) e Setores Censitários Urbano/Rural",
            Some("https://www.ibge.gov.br/geociencias/organizacao-do-territorio/malhas-territoriais.html"),
            "Município sem malha oficial de bairros publicada no IBGE Censo 2022; setores censitários pendentes (--sync-setores-rurais).",
            &now,
        )?;

        // Eixo F — Canais Oficiais de Protocolo
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "F",
            "falabr_cgu_ouvidorias",
            "CGU / Fala.BR — Rede Nacional de Ouvidorias e e-SIC",
            Some("https://falabr.cgu.gov.br/"),
            "Fase 3: mapeamento de ouvidorias oficiais aderentes ao Fala.BR.",
            &now,
        )?;
        upsert_pending_if_untracked_db(
            tx,
            mun_tid,
            "F",
            "canais_institucionais_verificados",
            "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
            None,
            "Fase 3: registro auditado no ledger restrito a domínios governamentais oficiais.",
            &now,
        )?;

        Ok(())
    })?;

    Ok(EnrichCityResult {
        subregions_count,
        neighborhoods_count,
        indicators_count,
        facilities_count: cnes_live_count,
        authorities_count: 17,
        orgs_count: 0,
        mandates_count: 0,
        loa_rows_count,
        contracts_count,
        siconfi_live,
        cnes_live_count,
        geojson_path: geo_file.display().to_string(),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use capiba_store::territory_repo::upsert_data_provenance;

    #[test]
    fn upsert_pending_if_untracked_preserves_ingested_and_omission_statuses() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_city_detail_prov_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db = dir.join("test.db");
        let conn = open_connection(&db).expect("open");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', ?1)",
            [&now],
        )
        .expect("ins mun");

        upsert_pending_if_untracked(
            &conn,
            "br-pe-recife",
            "B",
            "mapas_culturais",
            "MinC",
            Some("https://mapas.cultura.gov.br/"),
            "pendente",
            &now,
        )
        .expect("pending 1");
        let st1: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'mapas_culturais'",
                [],
                |r| r.get(0),
            )
            .expect("sel 1");
        assert_eq!(st1, "connector_pending");

        for preserved in ["ingested", "measured_zero", "entity_omission_verified", "inapplicable"] {
            let sc = format!("src_{preserved}");
            upsert_data_provenance(
                &conn,
                "br-pe-recife",
                "B",
                &sc,
                "Fonte Real",
                preserved,
                Some(2024),
                12,
                Some("https://example.gov.br"),
                Some("abc123"),
                "ok",
                &now,
            )
            .expect("seed status");
            upsert_pending_if_untracked(
                &conn,
                "br-pe-recife",
                "B",
                &sc,
                "Fonte Real",
                Some("https://example.gov.br"),
                "tentativa overwrite",
                &now,
            )
            .expect("try overwrite");
            let got: (String, i64) = conn
                .query_row(
                    "SELECT status, records_count FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = ?1",
                    [&sc],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("read status");
            assert_eq!(got.0, preserved);
            assert_eq!(got.1, 12);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}


