//! Fixture Offline Determinística para testes unitários e E2E sem acesso à rede.
//! NUNCA é invocada em produção pelo orquestrador nacional (`--brasil`).

pub mod capital_seed;
pub mod territory_seed;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use capiba_store::db::{init_schema, open_connection};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{
    append_event, create_signed_checkpoint, utc_now_iso, verify_chain,
};
use capiba_store::pqc::HybridKeypair;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::offline_fixture::capital_seed::{
    CONTRACTS_SOURCE_NAME, CONTRACTS_SOURCE_URL, LOA_SOURCE_NAME, LOA_SOURCE_URL,
    build_recife_contractors_and_contracts, build_recife_loa_execution,
};
use crate::offline_fixture::territory_seed::{
    DEFAULT_MUN_DOMICILIOS, DEFAULT_MUN_POP, DEFAULT_MUN_POP_0_3, DEFAULT_MUN_POP_0_17,
    DEFAULT_MUN_RENDA, DEFAULT_MUN_SANEAMENTO, PROVENANCE_IBGE_URL, PROVENANCE_TSE_URL,
    RECIFE_RPAS, build_authority_units, build_community_orgs, build_competence_routing_rules,
    build_mandates_and_tse_votes, build_public_facilities, build_territories,
};

#[derive(Debug, Clone)]
pub struct EtlOptions {
    pub db_path: PathBuf,
    pub static_dir: PathBuf,
    pub online: bool,
    pub signing_seed: String,
}

impl Default for EtlOptions {
    fn default() -> Self {
        Self {
            db_path: capiba_store::env_file::get_env_var("CAPIBA_DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db")),
            static_dir: capiba_store::env_file::get_env_var("CAPIBA_STATIC_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data/static")),
            online: true,
            signing_seed: capiba_store::env_file::get_env_var("CAPIBA_SIGNING_SEED")
                .unwrap_or_else(|| String::from("capiba-dev-pqc-signing-seed-brasil-v1")),
        }
    }
}

struct OfflineSourceSnapshot {
    live: bool,
    source_name: String,
    source_url: String,
    populacao_total: Option<f64>,
    domicilios_ocupados: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtlRunReport {
    pub db_path: String,
    pub static_dir: String,
    pub ibge_live: bool,
    pub recife_ckan_live: bool,
    pub territories_count: usize,
    pub rpas_count: usize,
    pub bairros_count: usize,
    pub indicators_count: usize,
    pub facilities_count: usize,
    pub authorities_count: usize,
    pub mandates_count: usize,
    pub tse_votes_count: usize,
    pub routing_rules_count: usize,
    pub community_orgs_count: usize,
    pub loa_rows_count: usize,
    pub contractors_count: usize,
    pub contracts_count: usize,
    pub ledger_valid: bool,
    pub ledger_entries: usize,
    pub checkpoint_signature_scheme: Option<String>,
    pub generated_files: Vec<String>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[derive(Debug, Clone, Serialize)]
struct RpaAnalytics {
    territory_id: String,
    short_name: String,
    name: String,
    region_label: String,
    ibge_code: String,
    populacao_total: f64,
    populacao_0_17: f64,
    populacao_0_3: f64,
    domicilios_ocupados: f64,
    renda_domiciliar_media: f64,
    saneamento_adequado_pct: f64,
    facilities_total: usize,
    ct_count: usize,
    edu_count: usize,
    suas_count: usize,
    saude_count: usize,
    cultura_count: usize,
    osc_count: usize,
    public_network_count: usize,
    habitantes_por_ct: f64,
    populacao_0_17_por_ct: f64,
    populacao_0_17_por_equipamento: f64,
    equipamentos_por_10k_0_17: f64,
    oscs_por_100k_hab: f64,
    indice_cobertura_rede_protecao: f64,
}

/// Fixture síncrona 100% determinística offline (exclusiva para testes sem rede).
pub fn run_offline_fixture(db_path: &Path, static_dir: &Path) -> StoreResult<EtlRunReport> {
    let opts = EtlOptions {
        db_path: db_path.to_path_buf(),
        static_dir: static_dir.to_path_buf(),
        online: false,
        signing_seed: String::from("capiba-test-pqc-signing-seed-v1"),
    };
    let ibge = OfflineSourceSnapshot {
        live: false,
        source_name: String::from("IBGE Censo 2022 (fixture offline determinística)"),
        source_url: String::from(PROVENANCE_IBGE_URL),
        populacao_total: None,
        domicilios_ocupados: None,
    };
    let ckan = OfflineSourceSnapshot {
        live: false,
        source_name: String::from("Portal de Dados Abertos (fixture offline determinística)"),
        source_url: String::from("https://dados.gov.br/"),
        populacao_total: None,
        domicilios_ocupados: None,
    };
    run_offline_fixture_inner(&opts, &ibge, &ckan)
}

fn run_offline_fixture_inner(
    opts: &EtlOptions,
    ibge: &OfflineSourceSnapshot,
    ckan: &OfflineSourceSnapshot,
) -> StoreResult<EtlRunReport> {
    if let Some(parent) = opts.db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir DB: {e}")))?;
    }
    std::fs::create_dir_all(&opts.static_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir static: {e}")))?;

    let now_iso = utc_now_iso();
    let territories = build_territories();
    let (authorities, coverages) = build_authority_units();
    let (mandates, tse_votes) = build_mandates_and_tse_votes();
    let rules = build_competence_routing_rules();
    let facilities = build_public_facilities();
    let community_orgs = build_community_orgs();
    let loa_rows = build_recife_loa_execution();
    let (contractors, contracts) = build_recife_contractors_and_contracts(&facilities);

    // Mapa bairro -> RPA para agregação de equipamentos por RPA
    let mut parent_by_id: HashMap<&str, &str> = HashMap::new();
    for t in &territories {
        if let Some(ref p) = t.parent_id {
            parent_by_id.insert(t.id.as_str(), p.as_str());
        }
    }

    let mun_pop = ibge.populacao_total.unwrap_or(DEFAULT_MUN_POP);
    let mun_pop_0_17 = DEFAULT_MUN_POP_0_17;
    let mun_pop_0_3 = DEFAULT_MUN_POP_0_3;
    let mun_dom = ibge.domicilios_ocupados.unwrap_or(DEFAULT_MUN_DOMICILIOS);

    let total_child_weight: f64 = RECIFE_RPAS.iter().map(|r| r.pop_share * r.child_share).sum();

    let mut rpa_analytics: Vec<RpaAnalytics> = Vec::with_capacity(RECIFE_RPAS.len());
    for rpa in RECIFE_RPAS {
        let cw = rpa.pop_share * rpa.child_share;
        let pop = (mun_pop * rpa.pop_share).round();
        let pop_0_17 = (mun_pop_0_17 * (cw / total_child_weight)).round();
        let pop_0_3 = (mun_pop_0_3 * (cw / total_child_weight)).round();
        let dom = (mun_dom * rpa.pop_share).round();

        let mut fac_tot = 0;
        let mut ct_cnt = 0;
        let mut edu_cnt = 0;
        let mut suas_cnt = 0;
        let mut saude_cnt = 0;
        let mut cult_cnt = 0;
        let mut osc_cnt = 0;
        let mut pub_cnt = 0;

        for f in &facilities {
            let rpa_of_fac = parent_by_id
                .get(f.territory_id)
                .copied()
                .unwrap_or(f.territory_id);
            if rpa_of_fac == rpa.id {
                fac_tot += 1;
                match f.facility_type {
                    "ct_headquarters" => ct_cnt += 1,
                    "school" | "daycare" => edu_cnt += 1,
                    "cras" | "creas" => suas_cnt += 1,
                    "ubs" | "caps" | "hospital_or_upa" => saude_cnt += 1,
                    "cultural_space" | "sports_space" => cult_cnt += 1,
                    "osc" => osc_cnt += 1,
                    _ => {}
                }
                if f.facility_type != "osc" {
                    pub_cnt += 1;
                }
            }
        }

        let hab_por_ct = round1(pop / (ct_cnt.max(1) as f64));
        let pop_0_17_por_ct = round1(pop_0_17 / (ct_cnt.max(1) as f64));
        let pop_0_17_por_eq = round1(pop_0_17 / (pub_cnt.max(1) as f64));
        let eq_10k = round2(((pub_cnt as f64) * 10_000.0) / pop_0_17.max(1.0));
        let osc_100k = round2(((osc_cnt as f64) * 100_000.0) / pop.max(1.0));

        let ct_score = (100_000.0 / hab_por_ct.max(1.0) * 100.0).min(100.0);
        let eq_score = (eq_10k * 20.0).min(100.0);
        let cov = round1(
            (0.40 * ct_score + 0.35 * rpa.saneamento_adequado_pct + 0.25 * eq_score).min(100.0),
        );

        let ibge_code = String::from(rpa.ibge_code);

        rpa_analytics.push(RpaAnalytics {
            territory_id: String::from(rpa.id),
            short_name: String::from(rpa.short_name),
            name: String::from(rpa.name),
            region_label: String::from(rpa.region_label),
            ibge_code,
            populacao_total: pop,
            populacao_0_17: pop_0_17,
            populacao_0_3: pop_0_3,
            domicilios_ocupados: dom,
            renda_domiciliar_media: rpa.renda_domiciliar_media,
            saneamento_adequado_pct: rpa.saneamento_adequado_pct,
            facilities_total: fac_tot,
            ct_count: ct_cnt,
            edu_count: edu_cnt,
            suas_count: suas_cnt,
            saude_count: saude_cnt,
            cultura_count: cult_cnt,
            osc_count: osc_cnt,
            public_network_count: pub_cnt,
            habitantes_por_ct: hab_por_ct,
            populacao_0_17_por_ct: pop_0_17_por_ct,
            populacao_0_17_por_equipamento: pop_0_17_por_eq,
            equipamentos_por_10k_0_17: eq_10k,
            oscs_por_100k_hab: osc_100k,
            indice_cobertura_rede_protecao: cov,
        });
    }

    let mun_fac_tot = facilities.len();
    let mun_ct_cnt = facilities
        .iter()
        .filter(|f| f.facility_type == "ct_headquarters")
        .count()
        .max(1);
    let mun_osc_cnt = facilities
        .iter()
        .filter(|f| f.facility_type == "osc")
        .count();
    let mun_pub_net = (mun_fac_tot - mun_osc_cnt).max(1);
    let tot_pop: f64 = rpa_analytics.iter().map(|r| r.populacao_total).sum();
    let tot_0_17: f64 = rpa_analytics.iter().map(|r| r.populacao_0_17).sum();
    let avg_cov = round1(
        rpa_analytics
            .iter()
            .map(|r| r.indice_cobertura_rede_protecao)
            .sum::<f64>()
            / (rpa_analytics.len().max(1) as f64),
    );
    let mun_hab_por_ct = round1(tot_pop / (mun_ct_cnt as f64));
    let mun_0_17_por_ct = round1(tot_0_17 / (mun_ct_cnt as f64));
    let mun_0_17_por_eq = round1(tot_0_17 / (mun_pub_net as f64));
    let mun_eq_10k = round2(((mun_pub_net as f64) * 10_000.0) / tot_0_17.max(1.0));
    let mun_osc_100k = round2(((mun_osc_cnt as f64) * 100_000.0) / tot_pop.max(1.0));

    // Persistência SQLite em transação atômica
    let mut conn = open_connection(&opts.db_path)?;
    init_schema(&conn)?;

    let tx = conn.transaction()?;

    // Fundação Nacional (Brasil + Órgãos Federais + Regras Universais Matriz 3D + Catálogo IBGE base)
    crate::national::orchestrator::ensure_national_foundation(&tx)?;
    crate::national::orchestrator::seed_fallback_municipalities_catalog(&tx)?;

    // Territórios
    {
        let mut stmt = tx.prepare(
            "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                parent_id = excluded.parent_id,
                level = excluded.level,
                name = excluded.name,
                ibge_code = excluded.ibge_code,
                geometry_ref = excluded.geometry_ref,
                centroid_lat = excluded.centroid_lat,
                centroid_lon = excluded.centroid_lon,
                metadata_json = excluded.metadata_json",
        )?;
        for t in &territories {
            stmt.execute(params![
                t.id,
                t.parent_id,
                t.level,
                t.name,
                t.ibge_code,
                t.geometry_ref,
                t.centroid_lat,
                t.centroid_lon,
                t.metadata.to_string(),
                now_iso
            ])?;
        }
    }

    // Autoridades (primeiro sem escalation_target_id para evitar ciclos FK, depois UPDATE)
    {
        let mut stmt = tx.prepare(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, escalation_target_id, sla_days,
                official_channels_json, active, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, 1, ?10)
             ON CONFLICT(id) DO UPDATE SET
                parent_unit_id = excluded.parent_unit_id,
                name = excluded.name,
                branch = excluded.branch,
                unit_kind = excluded.unit_kind,
                scope_level = excluded.scope_level,
                can_receive_direct_dispatch = excluded.can_receive_direct_dispatch,
                sla_days = excluded.sla_days,
                official_channels_json = json_patch(
                    CASE
                        WHEN json_valid(excluded.official_channels_json)
                         AND json_type(excluded.official_channels_json) = 'object'
                        THEN excluded.official_channels_json
                        ELSE '{}'
                    END,
                    CASE
                        WHEN json_valid(authority_units.official_channels_json)
                         AND json_type(authority_units.official_channels_json) = 'object'
                        THEN authority_units.official_channels_json
                        ELSE '{}'
                    END
                ),
                active = 1",
        )?;
        for u in &authorities {
            stmt.execute(params![
                u.id,
                u.parent_unit_id,
                u.name,
                u.branch,
                u.unit_kind,
                u.scope_level,
                u.can_receive_direct_dispatch,
                u.sla_days,
                u.official_channels.to_string(),
                now_iso
            ])?;
        }
        let mut esc_stmt = tx.prepare(
            "UPDATE authority_units SET escalation_target_id = ?1 WHERE id = ?2",
        )?;
        for u in &authorities {
            if let Some(ref esc) = u.escalation_target_id {
                esc_stmt.execute(params![esc, u.id])?;
            }
        }
    }

    // Cobertura territorial de autoridades
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO authority_territories (
                authority_unit_id, territory_id, coverage_role
             ) VALUES (?1, ?2, ?3)",
        )?;
        for (aid, tid, role) in &coverages {
            stmt.execute(params![aid, tid, role])?;
        }
    }

    // Mandatos & Votos TSE
    {
        let mut mstmt = tx.prepare(
            "INSERT INTO mandates (
                id, authority_unit_id, legislative_house_id, holder_name,
                role_title, tse_candidate_sq, party_acronym, term_start,
                term_end, status, public_source_url, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                authority_unit_id = excluded.authority_unit_id,
                legislative_house_id = excluded.legislative_house_id,
                holder_name = excluded.holder_name,
                role_title = excluded.role_title,
                tse_candidate_sq = excluded.tse_candidate_sq,
                party_acronym = excluded.party_acronym,
                term_start = excluded.term_start,
                term_end = excluded.term_end,
                status = excluded.status,
                public_source_url = excluded.public_source_url",
        )?;
        for m in &mandates {
            mstmt.execute(params![
                m.id,
                m.authority_unit_id,
                m.legislative_house_id,
                m.holder_name,
                m.role_title,
                m.tse_candidate_sq,
                m.party_acronym,
                m.term_start,
                m.term_end,
                PROVENANCE_TSE_URL,
                now_iso
            ])?;
        }

        let mut vstmt = tx.prepare(
            "INSERT OR REPLACE INTO mandate_territory_votes (
                mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for v in &tse_votes {
            vstmt.execute(params![
                v.mandate_id,
                v.territory_id,
                v.election_year,
                v.nominal_votes,
                v.vote_share_ppm,
                v.source_name
            ])?;
        }
    }

    // Regras Matriz 3D
    {
        let mut stmt = tx.prepare(
            "INSERT INTO competence_routing_rules (
                id, policy_domain_code, demand_nature, federative_sphere,
                target_unit_kind, target_scope_level, authority_unit_id,
                raci_role, activation_stage, include_top_k_legislators, notes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                policy_domain_code = excluded.policy_domain_code,
                demand_nature = excluded.demand_nature,
                federative_sphere = excluded.federative_sphere,
                target_unit_kind = excluded.target_unit_kind,
                target_scope_level = excluded.target_scope_level,
                authority_unit_id = excluded.authority_unit_id,
                raci_role = excluded.raci_role,
                activation_stage = excluded.activation_stage,
                include_top_k_legislators = excluded.include_top_k_legislators,
                notes = excluded.notes",
        )?;
        for r in &rules {
            stmt.execute(params![
                r.id,
                r.policy_domain_code,
                r.demand_nature,
                r.federative_sphere,
                r.target_unit_kind,
                r.target_scope_level,
                r.authority_unit_id,
                r.raci_role,
                r.activation_stage,
                r.include_top_k_legislators,
                r.notes
            ])?;
        }
    }

    // Equipamentos públicos
    {
        let mut stmt = tx.prepare(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                managing_authority_id, name, address, lat, lon, source_name, external_id,
                metadata_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, '{}', ?13)
             ON CONFLICT(id) DO UPDATE SET
                territory_id = excluded.territory_id,
                facility_type = excluded.facility_type,
                managing_sphere = excluded.managing_sphere,
                policy_domain_code = excluded.policy_domain_code,
                managing_authority_id = excluded.managing_authority_id,
                name = excluded.name,
                address = excluded.address,
                lat = excluded.lat,
                lon = excluded.lon,
                source_name = excluded.source_name,
                external_id = excluded.external_id,
                updated_at = excluded.updated_at",
        )?;
        for f in &facilities {
            stmt.execute(params![
                f.id,
                f.territory_id,
                f.facility_type,
                f.managing_sphere,
                f.policy_domain_code,
                f.managing_authority_id,
                f.name,
                f.address,
                f.lat,
                f.lon,
                f.source_name,
                f.id,
                now_iso
            ])?;
        }
    }

    // Organizações populares
    {
        let mut stmt = tx.prepare(
            "INSERT INTO community_orgs (
                id, name, territory_id, org_type, verification_status, contact_public_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                territory_id = excluded.territory_id,
                org_type = excluded.org_type,
                verification_status = excluded.verification_status,
                contact_public_json = excluded.contact_public_json",
        )?;
        for o in &community_orgs {
            stmt.execute(params![
                o.id,
                o.name,
                o.territory_id,
                o.org_type,
                o.verification_status,
                o.contact_public.to_string(),
                now_iso
            ])?;
        }
    }

    // Indicadores territoriais (Município + 6 RPAs = 84 indicadores)
    let mut indicators_count = 0_usize;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;

        let mut ins_ind = |tid: &str, key: &str, val: f64, unit: &str, yr: i64, src: &str, url: &str| -> StoreResult<()> {
            stmt.execute(params![
                tid,
                key,
                crate::common::scale_metric_x10000(val),
                unit,
                yr,
                src,
                url,
                now_iso
            ])?;
            indicators_count += 1;
            Ok(())
        };

        let comp_src = "Capiba ETL Rust (IBGE 2022 + Rede Recife)";
        let mun_inds: &[(&str, f64, &str, i64, &str, &str)] = &[
            ("populacao_total", mun_pop, "hab", 2022, &ibge.source_name, &ibge.source_url),
            ("populacao_0_17", mun_pop_0_17, "hab", 2022, &ibge.source_name, &ibge.source_url),
            ("populacao_0_3", mun_pop_0_3, "hab", 2022, &ibge.source_name, &ibge.source_url),
            ("domicilios_ocupados", mun_dom, "domicilios", 2022, &ibge.source_name, &ibge.source_url),
            ("renda_domiciliar_media", DEFAULT_MUN_RENDA, "BRL", 2022, &ibge.source_name, PROVENANCE_IBGE_URL),
            ("saneamento_adequado_pct", DEFAULT_MUN_SANEAMENTO, "%", 2022, &ibge.source_name, PROVENANCE_IBGE_URL),
            ("habitantes_por_ct", mun_hab_por_ct, "hab/CT", 2024, comp_src, PROVENANCE_IBGE_URL),
            ("populacao_0_17_por_ct", mun_0_17_por_ct, "criancas/CT", 2024, comp_src, PROVENANCE_IBGE_URL),
            ("populacao_0_17_por_equipamento", mun_0_17_por_eq, "criancas/equip", 2024, comp_src, PROVENANCE_IBGE_URL),
            ("equipamentos_por_10k_0_17", mun_eq_10k, "equip/10k", 2024, comp_src, PROVENANCE_IBGE_URL),
            ("oscs_por_100k_hab", mun_osc_100k, "OSCs/100k", 2024, comp_src, PROVENANCE_IBGE_URL),
            ("indice_cobertura_rede_protecao", avg_cov, "score_0_100", 2024, comp_src, PROVENANCE_IBGE_URL),
        ];
        for &(k, v, u, y, s, url) in mun_inds {
            ins_ind("br-pe-recife", k, v, u, y, s, url)?;
        }

        for r in &rpa_analytics {
            let r_inds: &[(&str, f64, &str, i64, &str, &str)] = &[
                ("populacao_total", r.populacao_total, "hab", 2022, &ibge.source_name, &ibge.source_url),
                ("populacao_0_17", r.populacao_0_17, "hab", 2022, &ibge.source_name, &ibge.source_url),
                ("populacao_0_3", r.populacao_0_3, "hab", 2022, &ibge.source_name, &ibge.source_url),
                ("domicilios_ocupados", r.domicilios_ocupados, "domicilios", 2022, &ibge.source_name, &ibge.source_url),
                ("renda_domiciliar_media", r.renda_domiciliar_media, "BRL", 2022, &ibge.source_name, PROVENANCE_IBGE_URL),
                ("saneamento_adequado_pct", r.saneamento_adequado_pct, "%", 2022, &ibge.source_name, PROVENANCE_IBGE_URL),
                ("habitantes_por_ct", r.habitantes_por_ct, "hab/CT", 2024, comp_src, PROVENANCE_IBGE_URL),
                ("populacao_0_17_por_ct", r.populacao_0_17_por_ct, "criancas/CT", 2024, comp_src, PROVENANCE_IBGE_URL),
                ("populacao_0_17_por_equipamento", r.populacao_0_17_por_equipamento, "criancas/equip", 2024, comp_src, PROVENANCE_IBGE_URL),
                ("equipamentos_por_10k_0_17", r.equipamentos_por_10k_0_17, "equip/10k", 2024, comp_src, PROVENANCE_IBGE_URL),
                ("oscs_por_100k_hab", r.oscs_por_100k_hab, "OSCs/100k", 2024, comp_src, PROVENANCE_IBGE_URL),
                ("indice_cobertura_rede_protecao", r.indice_cobertura_rede_protecao, "score_0_100", 2024, comp_src, PROVENANCE_IBGE_URL),
            ];
            for &(k, v, u, y, s, url) in r_inds {
                ins_ind(&r.territory_id, k, v, u, y, s, url)?;
            }
        }
    }

    // LOA (Execução orçamentária em centavos inteiros)
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO budget_execution_loa (
                territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                loa_function_code, authorized_cents, committed_cents, liquidated_cents,
                paid_cents, source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for l in &loa_rows {
            stmt.execute(params![
                l.territory_id,
                l.authority_unit_id,
                l.policy_domain_code,
                l.fiscal_year,
                l.loa_function_code,
                l.authorized_cents,
                l.committed_cents,
                l.liquidated_cents,
                l.paid_cents,
                LOA_SOURCE_NAME,
                LOA_SOURCE_URL,
                now_iso
            ])?;
        }
    }

    // Contratadas (CNPJ) & Contratos Públicos & Vínculos a equipamentos
    {
        let mut cstmt = tx.prepare(
            "INSERT INTO contractors (
                id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                cnpj = excluded.cnpj,
                legal_name = excluded.legal_name,
                trade_name = excluded.trade_name,
                entity_kind = excluded.entity_kind,
                source_name = excluded.source_name",
        )?;
        for c in &contractors {
            cstmt.execute(params![
                c.id,
                c.cnpj,
                c.legal_name,
                c.trade_name,
                c.entity_kind,
                CONTRACTS_SOURCE_NAME,
                now_iso
            ])?;
        }

        let mut pstmt = tx.prepare(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id,
                policy_domain_code, object_summary, initial_value_cents,
                amendments_value_cents, paid_value_cents, start_date, end_date,
                status, source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'active', ?13, ?14, ?15)
             ON CONFLICT(id) DO UPDATE SET
                contract_number = excluded.contract_number,
                contractor_id = excluded.contractor_id,
                authority_unit_id = excluded.authority_unit_id,
                territory_id = excluded.territory_id,
                policy_domain_code = excluded.policy_domain_code,
                object_summary = excluded.object_summary,
                initial_value_cents = excluded.initial_value_cents,
                amendments_value_cents = excluded.amendments_value_cents,
                paid_value_cents = excluded.paid_value_cents,
                start_date = excluded.start_date,
                end_date = excluded.end_date,
                status = excluded.status,
                source_name = excluded.source_name,
                source_url = excluded.source_url,
                updated_at = excluded.updated_at",
        )?;
        let mut lstmt = tx.prepare(
            "INSERT OR IGNORE INTO contract_facilities (contract_id, facility_id) VALUES (?1, ?2)",
        )?;
        for ct in &contracts {
            pstmt.execute(params![
                ct.id,
                ct.contract_number,
                ct.contractor_id,
                ct.authority_unit_id,
                ct.territory_id,
                ct.policy_domain_code,
                ct.object_summary,
                ct.initial_value_cents,
                ct.amendments_value_cents,
                ct.paid_value_cents,
                ct.start_date,
                ct.end_date,
                CONTRACTS_SOURCE_NAME,
                CONTRACTS_SOURCE_URL,
                now_iso
            ])?;
            for &fid in &ct.facility_ids {
                lstmt.execute(params![ct.id, fid])?;
            }
        }
    }

    // Evento no audit_ledger + Checkpoint Merkle assinado com PQC híbrido
    let keypair = HybridKeypair::from_seed_material(&opts.signing_seed)?;
    append_event(
        &tx,
        "etl_snapshot_loaded",
        "br-pe-recife",
        &json!({
            "territories_count": territories.len(),
            "indicators_count": indicators_count,
            "facilities_count": facilities.len(),
            "authorities_count": authorities.len(),
            "mandates_count": mandates.len(),
            "tse_votes_count": tse_votes.len(),
            "routing_rules_count": rules.len(),
            "community_orgs_count": community_orgs.len(),
            "loa_rows_count": loa_rows.len(),
            "contractors_count": contractors.len(),
            "contracts_count": contracts.len(),
            "ibge_live": ibge.live,
            "recife_ckan_live": ckan.live,
        }),
        Some(&now_iso),
    )?;
    let cp = create_signed_checkpoint(&tx, Some("etl-recife-rust"), Some(&keypair), Some(&now_iso))?;

    tx.commit()?;

    let verification = verify_chain(&conn)?;

    // Artefato estático no caminho canônico `municipalities/br-pe-recife.geojson`
    let rpas_geojson = build_rpas_geojson(&rpa_analytics);
    let mun_dir = opts.static_dir.join("municipalities");
    std::fs::create_dir_all(&mun_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir municipalities: {e}")))?;
    let p_mun_geo = mun_dir.join("br-pe-recife.geojson");
    write_pretty_json(&p_mun_geo, &rpas_geojson)?;

    Ok(EtlRunReport {
        db_path: opts.db_path.display().to_string(),
        static_dir: opts.static_dir.display().to_string(),
        ibge_live: ibge.live,
        recife_ckan_live: ckan.live,
        territories_count: territories.len(),
        rpas_count: RECIFE_RPAS.len(),
        bairros_count: territories.iter().filter(|t| t.level == "neighborhood").count(),
        indicators_count,
        facilities_count: facilities.len(),
        authorities_count: authorities.len(),
        mandates_count: mandates.len(),
        tse_votes_count: tse_votes.len(),
        routing_rules_count: rules.len(),
        community_orgs_count: community_orgs.len(),
        loa_rows_count: loa_rows.len(),
        contractors_count: contractors.len(),
        contracts_count: contracts.len(),
        ledger_valid: verification.valid,
        ledger_entries: verification.checked_entries,
        checkpoint_signature_scheme: cp.signature_scheme,
        generated_files: vec![p_mun_geo.display().to_string()],
    })
}

fn write_pretty_json(path: &Path, val: &Value) -> StoreResult<()> {
    let text = serde_json::to_string_pretty(val)
        .map_err(|e| StoreError::BadRequest(format!("Erro JSON: {e}")))?;
    std::fs::write(path, text)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao gravar {}: {e}", path.display())))
}

fn build_rpas_geojson(analytics: &[RpaAnalytics]) -> Value {
    let by_id: HashMap<&str, &RpaAnalytics> = analytics
        .iter()
        .map(|a| (a.territory_id.as_str(), a))
        .collect();
    let features: Vec<Value> = RECIFE_RPAS
        .iter()
        .map(|rpa| {
            let st = by_id[rpa.id];
            json!({
                "type": "Feature",
                "id": rpa.id,
                "properties": {
                    "id": rpa.id,
                    "name": rpa.name,
                    "short_name": rpa.short_name,
                    "region_label": rpa.region_label,
                    "ibge_code": st.ibge_code,
                    "centroid_lat": rpa.centroid_lat,
                    "centroid_lon": rpa.centroid_lon,
                    "populacao_total": st.populacao_total as i64,
                    "populacao_0_17": st.populacao_0_17 as i64,
                    "renda_domiciliar_media": st.renda_domiciliar_media,
                    "saneamento_adequado_pct": st.saneamento_adequado_pct,
                    "facilities_total": st.facilities_total,
                    "ct_count": st.ct_count,
                    "habitantes_por_ct": st.habitantes_por_ct,
                    "indice_cobertura_rede_protecao": st.indice_cobertura_rede_protecao,
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [rpa.polygon],
                }
            })
        })
        .collect();
    json!({
        "type": "FeatureCollection",
        "name": "br-pe-recife",
        "features": features,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_fixture_seeds_all_tables_with_valid_fks_and_pqc_checkpoint() {
        let tmp = std::env::temp_dir().join(format!("capiba_etl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db = tmp.join("capiba_brasil_test.db");
        let stat = tmp.join("static");

        let rep = run_offline_fixture(&db, &stat).expect("offline fixture");
        assert_eq!(rep.territories_count, 103);
        assert_eq!(rep.rpas_count, 6);
        assert_eq!(rep.bairros_count, 94);
        assert_eq!(rep.indicators_count, 84);
        assert_eq!(rep.facilities_count, 62);
        assert_eq!(rep.authorities_count, 87);
        assert_eq!(rep.mandates_count, 13);
        assert_eq!(rep.tse_votes_count, 78);
        assert!(rep.routing_rules_count >= 1600);
        assert_eq!(rep.community_orgs_count, 7);
        assert_eq!(rep.loa_rows_count, 5);
        assert_eq!(rep.contractors_count, 5);
        assert_eq!(rep.contracts_count, 5);
        assert!(rep.ledger_valid);
        assert_eq!(
            rep.checkpoint_signature_scheme.as_deref(),
            Some("ed25519+ml-dsa-65")
        );
        assert!(stat.join("municipalities/br-pe-recife.geojson").exists());

        // Injeta chave de runtime em official_channels_json antes da re-execução idempotente
        {
            let conn = open_connection(&db).expect("open pre-rerun");
            conn.execute(
                "UPDATE authority_units
                 SET official_channels_json = '{\"runtime_custom\":\"https://custom.gov.br\"}'
                 WHERE id = 'sec-educ-recife'",
                [],
            )
            .expect("inject runtime channel");
        }

        // Re-execução idempotente sobre o mesmo banco (não pode falhar por FOREIGN KEY!)
        let rep2 = run_offline_fixture(&db, &stat).expect("offline fixture re-run idempotent");
        assert!(rep2.ledger_valid);
        assert!(rep2.ledger_entries > rep.ledger_entries);
        {
            let conn = open_connection(&db).expect("open post-rerun");
            let ch_raw: String = conn
                .query_row(
                    "SELECT official_channels_json FROM authority_units WHERE id = 'sec-educ-recife'",
                    [],
                    |r| r.get(0),
                )
                .expect("read merged channels");
            let ch_val: Value = serde_json::from_str(&ch_raw).expect("json");
            assert_eq!(ch_val["runtime_custom"], "https://custom.gov.br");
        }

        // Testa ativação de qualquer outra cidade do país (offline) + roteamento Matriz 3D universal!
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let sp = rt
            .block_on(crate::national::orchestrator::activate_municipality(
                &db,
                &stat,
                &crate::national::orchestrator::ActivateMunicipalityInput {
                    ibge_code: Some(String::from("3550308")),
                    name: None,
                    uf: None,
                    online: false,
                },
            ))
            .expect("activate sao paulo");
        assert_eq!(sp.territory_id, "br-sp-sao-paulo");
        assert_eq!(sp.uf, "SP");

        let conn = open_connection(&db).expect("open");
        let prov = capiba_store::territory_repo::get_territory_provenance(&conn, "br-sp-sao-paulo")
            .expect("provenance sao paulo");
        assert!(prov.zero_synthetic_policy);
        assert_eq!(prov.axes_summary.len(), 6);
        assert!(prov.pending_connectors > 0);
        let targets = capiba_store::routing_repo::resolve_matrix_targets(
            &conn,
            "br-sp-sao-paulo",
            "educacao",
            "service_or_infrastructure_gap",
            "municipal",
            None,
        )
        .expect("matrix 3d sao paulo");
        // Deve resolver para a Secretaria de Educação de São Paulo + MP/TCE/TJ de SP (jamais vazar Recife/PE!)
        assert!(targets.iter().any(|t| t.authority_unit_id == "sec-educ-sp-sao-paulo"));
        assert!(targets.iter().any(|t| t.authority_unit_id == "tce-sp"));
        assert!(targets.iter().any(|t| t.status == "reference_only" && t.authority_unit_id.contains("sp")));
        assert!(!targets.iter().any(|t| t.authority_unit_id.contains("recife") || t.authority_unit_id.ends_with("-pe")));

        // Nenhum fórum sintético `org-%-forum-cidadao` pode ser criado ao ativar município
        let synthetic_forums: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM community_orgs WHERE id LIKE 'org-%-forum-cidadao'",
                [],
                |r| r.get(0),
            )
            .expect("count synthetic forums");
        assert_eq!(synthetic_forums, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

