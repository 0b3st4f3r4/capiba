//! Catálogo Nacional Brasileiro (27 UFs + 5.570 municípios via IBGE) e Provisionador
//! Universal de Municípios: ativa qualquer cidade do país sob demanda (online via API oficial
//! do IBGE ou offline com fallback determinístico), gerando malha territorial, GeoJSON,
//! indicadores Censo 2022 e grafo institucional completo (CT -> Prefeitura -> Câmara ->
//! MP -> Defensoria -> TCE -> TJ com inércia judicial -> União).

use std::collections::HashMap;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::{Connection, DEFAULT_POLICY_DOMAINS};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{
    append_event_tx, create_signed_checkpoint_tx, utc_now_iso, verify_chain_db,
};
use capiba_store::pqc::HybridKeypair;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};
use capiba_store::territory_repo::{count_municipalities_catalog_db, upsert_catalog_entry_db};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::bairro_match::slugify;
use crate::common::http::build_http_client;

pub const IBGE_ALL_MUNICIPALITIES_URL: &str =
    "https://servicodados.ibge.gov.br/api/v1/localidades/municipios";

#[derive(Debug, Clone, Copy)]
pub struct StateDef {
    pub uf: &'static str,
    pub ibge_code: &'static str,
    pub name: &'static str,
    pub region: &'static str,
    pub capital: &'static str,
    pub capital_ibge: &'static str,
    pub lat: f64,
    pub lon: f64,
    pub capital_pop: f64,
    pub leg_house: &'static str,
    pub mp_acronym: &'static str,
    pub dpe_acronym: &'static str,
    pub tce_acronym: &'static str,
    pub tj_acronym: &'static str,
}

pub const BRAZIL_STATES: &[StateDef] = &[
    StateDef { uf: "AC", ibge_code: "12", name: "Acre", region: "Norte", capital: "Rio Branco", capital_ibge: "1200401", lat: -9.9754, lon: -67.8249, capital_pop: 364_756.0, leg_house: "ALEAC", mp_acronym: "MPAC", dpe_acronym: "DPE-AC", tce_acronym: "TCE-AC", tj_acronym: "TJAC" },
    StateDef { uf: "AL", ibge_code: "27", name: "Alagoas", region: "Nordeste", capital: "Maceió", capital_ibge: "2704302", lat: -9.6658, lon: -35.7353, capital_pop: 957_916.0, leg_house: "ALE-AL", mp_acronym: "MPAL", dpe_acronym: "DPE-AL", tce_acronym: "TCE-AL", tj_acronym: "TJAL" },
    StateDef { uf: "AP", ibge_code: "16", name: "Amapá", region: "Norte", capital: "Macapá", capital_ibge: "1600303", lat: 0.0349, lon: -51.0694, capital_pop: 442_933.0, leg_house: "ALAP", mp_acronym: "MPAP", dpe_acronym: "DPE-AP", tce_acronym: "TCE-AP", tj_acronym: "TJAP" },
    StateDef { uf: "AM", ibge_code: "13", name: "Amazonas", region: "Norte", capital: "Manaus", capital_ibge: "1302603", lat: -3.1190, lon: -60.0217, capital_pop: 2_063_689.0, leg_house: "ALEAM", mp_acronym: "MPAM", dpe_acronym: "DPE-AM", tce_acronym: "TCE-AM", tj_acronym: "TJAM" },
    StateDef { uf: "BA", ibge_code: "29", name: "Bahia", region: "Nordeste", capital: "Salvador", capital_ibge: "2927408", lat: -12.9714, lon: -38.5014, capital_pop: 2_417_678.0, leg_house: "ALBA", mp_acronym: "MPBA", dpe_acronym: "DPE-BA", tce_acronym: "TCE-BA", tj_acronym: "TJBA" },
    StateDef { uf: "CE", ibge_code: "23", name: "Ceará", region: "Nordeste", capital: "Fortaleza", capital_ibge: "2304400", lat: -3.7319, lon: -38.5267, capital_pop: 2_428_708.0, leg_house: "ALECE", mp_acronym: "MPCE", dpe_acronym: "DPE-CE", tce_acronym: "TCE-CE", tj_acronym: "TJCE" },
    StateDef { uf: "DF", ibge_code: "53", name: "Distrito Federal", region: "Centro-Oeste", capital: "Brasília", capital_ibge: "5300108", lat: -15.7939, lon: -47.8828, capital_pop: 2_817_381.0, leg_house: "CLDF", mp_acronym: "MPDFT", dpe_acronym: "DPDF", tce_acronym: "TCDF", tj_acronym: "TJDFT" },
    StateDef { uf: "ES", ibge_code: "32", name: "Espírito Santo", region: "Sudeste", capital: "Vitória", capital_ibge: "3205309", lat: -20.3155, lon: -40.3128, capital_pop: 322_869.0, leg_house: "ALES", mp_acronym: "MPES", dpe_acronym: "DPE-ES", tce_acronym: "TCE-ES", tj_acronym: "TJES" },
    StateDef { uf: "GO", ibge_code: "52", name: "Goiás", region: "Centro-Oeste", capital: "Goiânia", capital_ibge: "5208707", lat: -16.6869, lon: -49.2648, capital_pop: 1_437_366.0, leg_house: "ALEGO", mp_acronym: "MPGO", dpe_acronym: "DPE-GO", tce_acronym: "TCE-GO", tj_acronym: "TJGO" },
    StateDef { uf: "MA", ibge_code: "21", name: "Maranhão", region: "Nordeste", capital: "São Luís", capital_ibge: "2111300", lat: -2.5307, lon: -44.3068, capital_pop: 1_037_775.0, leg_house: "ALEMA", mp_acronym: "MPMA", dpe_acronym: "DPE-MA", tce_acronym: "TCE-MA", tj_acronym: "TJMA" },
    StateDef { uf: "MT", ibge_code: "51", name: "Mato Grosso", region: "Centro-Oeste", capital: "Cuiabá", capital_ibge: "5103403", lat: -15.6014, lon: -56.0979, capital_pop: 650_877.0, leg_house: "ALMT", mp_acronym: "MPMT", dpe_acronym: "DPE-MT", tce_acronym: "TCE-MT", tj_acronym: "TJMT" },
    StateDef { uf: "MS", ibge_code: "50", name: "Mato Grosso do Sul", region: "Centro-Oeste", capital: "Campo Grande", capital_ibge: "5002704", lat: -20.4697, lon: -54.6201, capital_pop: 898_100.0, leg_house: "ALEMS", mp_acronym: "MPMS", dpe_acronym: "DPE-MS", tce_acronym: "TCE-MS", tj_acronym: "TJMS" },
    StateDef { uf: "MG", ibge_code: "31", name: "Minas Gerais", region: "Sudeste", capital: "Belo Horizonte", capital_ibge: "3106200", lat: -19.9167, lon: -43.9345, capital_pop: 2_315_560.0, leg_house: "ALMG", mp_acronym: "MPMG", dpe_acronym: "DPE-MG", tce_acronym: "TCE-MG", tj_acronym: "TJMG" },
    StateDef { uf: "PA", ibge_code: "15", name: "Pará", region: "Norte", capital: "Belém", capital_ibge: "1501402", lat: -1.4558, lon: -48.5044, capital_pop: 1_303_403.0, leg_house: "ALEPA", mp_acronym: "MPPA", dpe_acronym: "DPE-PA", tce_acronym: "TCE-PA", tj_acronym: "TJPA" },
    StateDef { uf: "PB", ibge_code: "25", name: "Paraíba", region: "Nordeste", capital: "João Pessoa", capital_ibge: "2507507", lat: -7.1195, lon: -34.8450, capital_pop: 833_932.0, leg_house: "ALPB", mp_acronym: "MPPB", dpe_acronym: "DPE-PB", tce_acronym: "TCE-PB", tj_acronym: "TJPB" },
    StateDef { uf: "PR", ibge_code: "41", name: "Paraná", region: "Sul", capital: "Curitiba", capital_ibge: "4106902", lat: -25.4284, lon: -49.2733, capital_pop: 1_773_718.0, leg_house: "ALEP", mp_acronym: "MPPR", dpe_acronym: "DPE-PR", tce_acronym: "TCE-PR", tj_acronym: "TJPR" },
    StateDef { uf: "PE", ibge_code: "26", name: "Pernambuco", region: "Nordeste", capital: "Recife", capital_ibge: "2611606", lat: -8.0476, lon: -34.8770, capital_pop: 1_488_920.0, leg_house: "ALEPE", mp_acronym: "MPPE", dpe_acronym: "DPE-PE", tce_acronym: "TCE-PE", tj_acronym: "TJPE" },
    StateDef { uf: "PI", ibge_code: "22", name: "Piauí", region: "Nordeste", capital: "Teresina", capital_ibge: "2211001", lat: -5.0892, lon: -42.8019, capital_pop: 866_300.0, leg_house: "ALEPI", mp_acronym: "MPPI", dpe_acronym: "DPE-PI", tce_acronym: "TCE-PI", tj_acronym: "TJPI" },
    StateDef { uf: "RJ", ibge_code: "33", name: "Rio de Janeiro", region: "Sudeste", capital: "Rio de Janeiro", capital_ibge: "3304557", lat: -22.9068, lon: -43.1729, capital_pop: 6_211_223.0, leg_house: "ALERJ", mp_acronym: "MPRJ", dpe_acronym: "DPE-RJ", tce_acronym: "TCE-RJ", tj_acronym: "TJRJ" },
    StateDef { uf: "RN", ibge_code: "24", name: "Rio Grande do Norte", region: "Nordeste", capital: "Natal", capital_ibge: "2408102", lat: -5.7945, lon: -35.2110, capital_pop: 751_300.0, leg_house: "ALRN", mp_acronym: "MPRN", dpe_acronym: "DPE-RN", tce_acronym: "TCE-RN", tj_acronym: "TJRN" },
    StateDef { uf: "RS", ibge_code: "43", name: "Rio Grande do Sul", region: "Sul", capital: "Porto Alegre", capital_ibge: "4314902", lat: -30.0346, lon: -51.2177, capital_pop: 1_332_845.0, leg_house: "ALRS", mp_acronym: "MPRS", dpe_acronym: "DPE-RS", tce_acronym: "TCE-RS", tj_acronym: "TJRS" },
    StateDef { uf: "RO", ibge_code: "11", name: "Rondônia", region: "Norte", capital: "Porto Velho", capital_ibge: "1100205", lat: -8.7612, lon: -63.9004, capital_pop: 460_434.0, leg_house: "ALE-RO", mp_acronym: "MPRO", dpe_acronym: "DPE-RO", tce_acronym: "TCE-RO", tj_acronym: "TJRO" },
    StateDef { uf: "RR", ibge_code: "14", name: "Roraima", region: "Norte", capital: "Boa Vista", capital_ibge: "1400100", lat: 2.8235, lon: -60.6758, capital_pop: 413_486.0, leg_house: "ALE-RR", mp_acronym: "MPRR", dpe_acronym: "DPE-RR", tce_acronym: "TCE-RR", tj_acronym: "TJRR" },
    StateDef { uf: "SC", ibge_code: "42", name: "Santa Catarina", region: "Sul", capital: "Florianópolis", capital_ibge: "4205407", lat: -27.5954, lon: -48.5480, capital_pop: 537_211.0, leg_house: "ALESC", mp_acronym: "MPSC", dpe_acronym: "DPE-SC", tce_acronym: "TCE-SC", tj_acronym: "TJSC" },
    StateDef { uf: "SP", ibge_code: "35", name: "São Paulo", region: "Sudeste", capital: "São Paulo", capital_ibge: "3550308", lat: -23.5505, lon: -46.6333, capital_pop: 11_451_999.0, leg_house: "ALESP", mp_acronym: "MPSP", dpe_acronym: "DPE-SP", tce_acronym: "TCE-SP", tj_acronym: "TJSP" },
    StateDef { uf: "SE", ibge_code: "28", name: "Sergipe", region: "Nordeste", capital: "Aracaju", capital_ibge: "2800308", lat: -10.9472, lon: -37.0731, capital_pop: 602_757.0, leg_house: "ALESE", mp_acronym: "MPSE", dpe_acronym: "DPE-SE", tce_acronym: "TCE-SE", tj_acronym: "TJSE" },
    StateDef { uf: "TO", ibge_code: "17", name: "Tocantins", region: "Norte", capital: "Palmas", capital_ibge: "1721000", lat: -10.1840, lon: -48.3336, capital_pop: 302_692.0, leg_house: "ALETO", mp_acronym: "MPTO", dpe_acronym: "DPE-TO", tce_acronym: "TCE-TO", tj_acronym: "TJTO" },
];

/// Cidades polo regionais adicionais já embutidas para busca/ativação offline imediata.
pub const EXTRA_HUB_CITIES: &[(&str, &str, &str, f64, f64, f64)] = &[
    ("2609600", "Olinda", "PE", -8.0089, -34.8553, 349_976.0),
    ("2607901", "Jaboatão dos Guararapes", "PE", -8.1128, -35.0150, 644_037.0),
    ("2604106", "Caruaru", "PE", -8.2833, -35.9761, 378_048.0),
    ("2611101", "Petrolina", "PE", -9.3891, -40.5027, 386_791.0),
    ("3509502", "Campinas", "SP", -22.9099, -47.0626, 1_139_047.0),
    ("3518800", "Guarulhos", "SP", -23.4543, -46.5337, 1_291_771.0),
    ("3548500", "Santos", "SP", -23.9608, -46.3336, 418_608.0),
    ("3303302", "Niterói", "RJ", -22.8833, -43.1036, 481_749.0),
    ("3170206", "Uberlândia", "MG", -18.9186, -48.2772, 713_224.0),
    ("2910800", "Feira de Santana", "BA", -12.2664, -38.9663, 616_272.0),
    ("4113700", "Londrina", "PR", -23.3045, -51.1696, 555_965.0),
    ("4209102", "Joinville", "SC", -26.3044, -48.8487, 616_317.0),
    ("4305108", "Caxias do Sul", "RS", -29.1678, -51.1794, 463_501.0),
    ("2307304", "Juazeiro do Norte", "CE", -7.2131, -39.3153, 286_120.0),
    ("1506807", "Santarém", "PA", -2.4431, -54.7083, 331_942.0),
    ("2504009", "Campina Grande", "PB", -7.2306, -35.8811, 419_379.0),
    ("2408003", "Mossoró", "RN", -5.1875, -37.3442, 264_577.0),
];

pub fn find_state_by_uf(uf: &str) -> Option<&'static StateDef> {
    let target = uf.trim().to_uppercase();
    BRAZIL_STATES.iter().find(|s| s.uf == target)
}

pub fn find_state_by_ibge_prefix(ibge_code: &str) -> Option<&'static StateDef> {
    if ibge_code.len() < 2 {
        return None;
    }
    let prefix = &ibge_code[..2];
    BRAZIL_STATES.iter().find(|s| s.ibge_code == prefix)
}

/// Popula o catálogo offline mínimo (27 capitais + cidades polo) garantindo busca instantânea mesmo sem internet.
pub fn seed_fallback_municipalities_catalog_db(db: &impl SqlExec) -> StoreResult<usize> {
    let now = utc_now_iso();
    let mut cnt = 0;
    for s in BRAZIL_STATES {
        upsert_catalog_entry_db(
            db,
            s.capital_ibge,
            s.capital,
            s.uf,
            s.name,
            s.region,
            Some(s.lat),
            Some(s.lon),
            &now,
        )?;
        cnt += 1;
    }
    for &(ibge, name, uf, lat, lon, _) in EXTRA_HUB_CITIES {
        if let Some(st) = find_state_by_uf(uf) {
            upsert_catalog_entry_db(
                db,
                ibge,
                name,
                st.uf,
                st.name,
                st.region,
                Some(lat),
                Some(lon),
                &now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

/// Wrapper compatível SQLite para `seed_fallback_municipalities_catalog_db`.
pub fn seed_fallback_municipalities_catalog(conn: &Connection) -> StoreResult<usize> {
    seed_fallback_municipalities_catalog_db(&SqliteConnRef(conn))
}

/// Sincroniza os **5.570 municípios brasileiros** diretamente da API oficial de Localidades do IBGE.
pub async fn sync_ibge_national_catalog(db_path: &Path, online: bool) -> StoreResult<usize> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_national_catalog_db(&db, online).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `sync_ibge_national_catalog`.
pub async fn sync_ibge_national_catalog_db(db: &CivicSqlDb, online: bool) -> StoreResult<usize> {
    db.init_schema()?;
    seed_fallback_municipalities_catalog_db(db)?;

    if !online {
        return Ok(count_municipalities_catalog_db(db)? as usize);
    }

    let existing = count_municipalities_catalog_db(db)?;
    if existing >= 5_500 {
        return Ok(existing as usize);
    }

    let Ok(client) = build_http_client(10) else {
        return Ok(count_municipalities_catalog_db(db)? as usize);
    };

    let resp = match client.get(IBGE_ALL_MUNICIPALITIES_URL).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            return Ok(count_municipalities_catalog_db(db)? as usize);
        }
    };

    let Ok(Value::Array(items)) = resp.json::<Value>().await else {
        return Ok(count_municipalities_catalog_db(db)? as usize);
    };

    let now = utc_now_iso();
    db.in_transaction(|tx| -> StoreResult<()> {
        for item in &items {
            let ibge_code = match item.get("id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            let Some(name) = item.get("nome").and_then(Value::as_str) else {
                continue;
            };
            let uf = item
                .pointer("/microrregiao/mesorregiao/UF/sigla")
                .or_else(|| item.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"))
                .and_then(Value::as_str)
                .or_else(|| find_state_by_ibge_prefix(&ibge_code).map(|s| s.uf))
                .unwrap_or("BR");
            let st_def = find_state_by_uf(uf);
            let state_name = st_def.map(|s| s.name).unwrap_or(uf);
            let region_name = st_def.map(|s| s.region).unwrap_or("Brasil");
            upsert_catalog_entry_db(
                tx,
                &ibge_code,
                name,
                uf,
                state_name,
                region_name,
                None,
                None,
                &now,
            )?;
        }
        Ok(())
    })?;
    Ok(count_municipalities_catalog_db(db)? as usize)
}

/// Garante a fundação nacional: território `br`, órgãos federais com especialização LOA e
/// regras genéricas universais da Matriz 3D (`authority_unit_id = NULL`) válidas para TODOS os
/// 5.570 municípios brasileiros.
pub fn ensure_national_foundation_db(db: &impl SqlExec) -> StoreResult<()> {
    let now = utc_now_iso();

    db.execute(
        "INSERT INTO territories (
            id, parent_id, level, name, ibge_code, geometry_ref,
            centroid_lat, centroid_lon, metadata_json, created_at
         ) VALUES ('br', NULL, 'country', 'Brasil', '76', NULL, -14.2350, -51.9253, '{\"iso2\":\"BR\"}', ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now.as_str())],
    )?;

    // Órgãos federais (com policy_domain_code para resolução universal!)
    #[allow(clippy::type_complexity)]
    let fed_units: &[(&str, Option<&str>, &str, &str, &str, i64, i64, Option<&str>)] = &[
        ("presidencia-br", None, "Presidência da República (Ouvidoria-Geral / Casa Civil)", "executive", "executive_head", 1, 30, None),
        ("mdhc-br", Some("presidencia-br"), "Ministério dos Direitos Humanos e da Cidadania (MDHC / CONANDA)", "executive", "secretariat_or_ministry", 1, 20, Some("infancia_juventude")),
        ("mec-br", Some("presidencia-br"), "Ministério da Educação (MEC / FNDE)", "executive", "secretariat_or_ministry", 1, 20, Some("educacao")),
        ("ms-br", Some("presidencia-br"), "Ministério da Saúde (SUS)", "executive", "secretariat_or_ministry", 1, 20, Some("saude")),
        ("mds-br", Some("presidencia-br"), "Ministério do Desenvolvimento e Assistência Social (MDS / SUAS)", "executive", "secretariat_or_ministry", 1, 20, Some("assistencia_social")),
        ("minc-br", Some("presidencia-br"), "Ministério da Cultura (MinC)", "executive", "secretariat_or_ministry", 1, 20, Some("cultura_esporte_lazer")),
        ("mcidades-br", Some("presidencia-br"), "Ministério das Cidades", "executive", "secretariat_or_ministry", 1, 20, Some("infraestrutura_saneamento_habitacao,mobilidade_transporte")),
        ("mjsp-br", Some("presidencia-br"), "Ministério da Justiça e Segurança Pública (MJSP)", "executive", "secretariat_or_ministry", 1, 20, Some("seguranca_ordem_publica")),
        ("mma-ibama-br", Some("presidencia-br"), "Ministério do Meio Ambiente e IBAMA", "executive", "secretariat_or_ministry", 1, 20, Some("meio_ambiente_defesa_civil")),
        ("mpo-br", Some("presidencia-br"), "Ministério do Planejamento e Orçamento (MPO)", "executive", "secretariat_or_ministry", 1, 20, Some("orcamento_integridade_administracao")),
        ("congresso-br", None, "Congresso Nacional", "legislative", "legislative_house", 1, 30, None),
        ("comissao-dh-camara-br", Some("congresso-br"), "Comissão de Direitos Humanos, Minorias e Igualdade Racial (Câmara dos Deputados)", "legislative", "legislative_committee", 1, 30, None),
        ("mpf-br", None, "Ministério Público Federal (MPF / Procuradoria da República)", "public_prosecutor", "prosecutor_office", 1, 20, None),
        ("dpu-br", None, "Defensoria Pública da União (DPU)", "public_defender", "defender_nucleus", 1, 20, None),
        ("cgu-br", None, "Controladoria-Geral da União (CGU / Fala.BR)", "audit_and_control", "comptroller_or_ombudsman", 1, 20, None),
        ("tcu-br", None, "Tribunal de Contas da União (TCU)", "audit_and_control", "audit_court", 1, 30, None),
        ("stf-br", None, "Supremo Tribunal Federal (STF)", "judiciary", "judicial_court_or_vara", 0, 30, None),
    ];

    for &(id, parent, name, branch, kind, disp, sla, dom) in fed_units {
        db.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, policy_domain_code,
                official_channels_json, active, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'federal', ?6, ?7, ?8, '{}', 1, ?9)
             ON CONFLICT(id) DO UPDATE SET
                policy_domain_code = COALESCE(EXCLUDED.policy_domain_code, authority_units.policy_domain_code)",
            &[
                SqlParam::from(id),
                SqlParam::from(parent),
                SqlParam::from(name),
                SqlParam::from(branch),
                SqlParam::from(kind),
                SqlParam::Int(disp),
                SqlParam::Int(sla),
                SqlParam::from(dom),
                SqlParam::from(now.as_str()),
            ],
        )?;
        db.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, 'br', 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(id)],
        )?;
    }

    // Regras universais da Matriz 3D (`authority_unit_id = NULL`) — válidas para QUALQUER município do Brasil!
    let insert_rule_sql = "INSERT INTO competence_routing_rules (
            id, policy_domain_code, demand_nature, federative_sphere,
            target_unit_kind, target_scope_level, authority_unit_id,
            raci_role, activation_stage, include_top_k_legislators, notes
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, ?10)
         ON CONFLICT DO NOTHING";
    let mut seq = 0_usize;
    let mut add_u = |domain: &str,
                     nature: &str,
                     sphere: &str,
                     kind: &str,
                     scope: &str,
                     role: &str,
                     stage: i64,
                     top_k: i64,
                     notes: &str|
     -> StoreResult<()> {
        seq += 1;
        let rid = format!("nat-rule-{seq:04}");
        db.execute(
            insert_rule_sql,
            &[
                SqlParam::from(rid.as_str()),
                SqlParam::from(domain),
                SqlParam::from(nature),
                SqlParam::from(sphere),
                SqlParam::from(kind),
                SqlParam::from(scope),
                SqlParam::from(role),
                SqlParam::Int(stage),
                SqlParam::Int(top_k),
                SqlParam::from(notes),
            ],
        )?;
        Ok(())
    };

    for &(domain, _, _, _, _, _) in DEFAULT_POLICY_DOMAINS {
        let use_ct = matches!(
            domain,
            "infancia_juventude"
                | "educacao"
                | "saude"
                | "assistencia_social"
                | "cultura_esporte_lazer"
        );
        for sphere in ["sub_municipal", "municipal", "state", "federal"] {
            let (exec_scope, leg_scope, top_k, mp_scope, def_scope, aud_scope, jud_scope) =
                match sphere {
                    "sub_municipal" | "municipal" => {
                        ("municipal", "municipal", 3, "municipal", "state", "state", "municipal")
                    }
                    "state" => ("state", "state", 3, "state", "state", "state", "state"),
                    _ => ("federal", "federal", 0, "federal", "federal", "federal", "federal"),
                };

            // 1. service_or_infrastructure_gap
            if sphere == "sub_municipal" && domain == "infancia_juventude" {
                add_u(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", "primary_executor", 1, 0, "Conselho Tutelar local como núcleo operacional primário.")?;
                add_u(domain, "service_or_infrastructure_gap", sphere, "rights_or_policy_council", "municipal", "articulator_requester", 1, 0, "Conselho Municipal dos Direitos da Criança e do Adolescente (CMDCA).")?;
            } else {
                add_u(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Secretaria/Ministério setorial competente pela função orçamentária LOA.")?;
                if use_ct {
                    add_u(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar local atua como articulador territorial.")?;
                }
            }
            add_u(domain, "service_or_infrastructure_gap", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 2, 0, "Controladoria e Ouvidoria acionadas no Estágio 2.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Comissão legislativa temática + parlamentares com base TSE no território.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 3, 0, "Provocação direta ao Ministério Público no Estágio 3.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "defender_nucleus", def_scope, "legal_guarantor", 3, 0, "Atuação coletiva da Defensoria Pública.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Fiscalização contábil e operacional pelo Tribunal de Contas.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial competente (somente referência — inércia judicial).")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Escalonamento federativo ao Ministério setorial no Estágio 4.")?;

            // 2. rights_omission_or_denial
            add_u(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Executor intimado a sanar omissão coletiva de direito.")?;
            if use_ct {
                add_u(domain, "rights_omission_or_denial", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar requisita serviço público (ECA art. 136).")?;
            }
            add_u(domain, "rights_omission_or_denial", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 2, 0, "Ministério Público acionado já no Estágio 2.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "defender_nucleus", def_scope, "legal_guarantor", 2, 0, "Defensoria Pública acionada para tutela coletiva.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Fiscalização parlamentar + base TSE.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Auditoria de conformidade de política pública.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial de referência (inércia judicial).")?;
            add_u(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Escalonamento federativo sistêmico.")?;

            // 3. normative_or_budget_need
            add_u(domain, "normative_or_budget_need", sphere, "legislative_committee", leg_scope, "legislative_oversight", 1, top_k, "Demanda normativa/orçamentária: Legislativo lidera no Estágio 1.")?;
            add_u(domain, "normative_or_budget_need", sphere, "executive_head", exec_scope, "primary_executor", 2, 0, "Chefia do Executivo para iniciativa orçamentária/LOA.")?;
            add_u(domain, "normative_or_budget_need", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Tribunal de Contas acompanha execução orçamentária.")?;
            add_u(domain, "normative_or_budget_need", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 3, 0, "MP acompanha mínimos constitucionais.")?;
            add_u(domain, "normative_or_budget_need", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Articulação federativa de repasses.")?;

            // 4. institutional_misconduct (anti-conflito)
            add_u(domain, "institutional_misconduct", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 1, 0, "Regra anti-conflito: Controladoria/Ouvidoria externa recebe primeiro.")?;
            add_u(domain, "institutional_misconduct", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 1, 0, "Regra anti-conflito: Ministério Público apura irregularidade.")?;
            add_u(domain, "institutional_misconduct", sphere, "audit_court", aud_scope, "audit_control", 2, 0, "Tribunal de Contas apura dano ao erário.")?;
            add_u(domain, "institutional_misconduct", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Controle político externo pelo Legislativo.")?;
            add_u(domain, "institutional_misconduct", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial de referência (inércia judicial).")?;
            add_u(domain, "institutional_misconduct", sphere, "audit_court", "federal", "audit_control", 4, 0, "Escalonamento federal de integridade (TCU).")?;

            // 5. judicial_order_noncompliance
            add_u(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 1, 0, "MP legitimado para executar decisão/TAC descumprido.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "defender_nucleus", def_scope, "legal_guarantor", 1, 0, "Defensoria atua no cumprimento de sentença coletiva.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 1, 0, "Foro judicial onde tramita a obrigação (somente referência).")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 2, 0, "Apuração administrativa pelo controle interno.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "executive_head", exec_scope, "primary_executor", 2, 0, "Chefia do Executivo intimada ao cumprimento.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Tribunal de Contas acompanha responsabilidade fiscal.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", "federal", "legal_guarantor", 4, 0, "Escalonamento ao MPF.")?;

            // 6. community_partnership
            if use_ct {
                add_u(domain, "community_partnership", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar articula rede local e OSCs.")?;
            }
            add_u(domain, "community_partnership", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Pasta executora formaliza parceria comunitária.")?;
            add_u(domain, "community_partnership", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Comissão legislativa apoia pactuação comunitária.")?;
            add_u(domain, "community_partnership", sphere, "executive_head", exec_scope, "primary_executor", 3, 0, "Integração intersetorial pela chefia do Executivo.")?;
            add_u(domain, "community_partnership", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Apoio federativo a programas de participação social.")?;
        }
    }

    Ok(())
}

/// Wrapper compatível SQLite para `ensure_national_foundation_db`.
pub fn ensure_national_foundation(conn: &Connection) -> StoreResult<()> {
    ensure_national_foundation_db(&SqliteConnRef(conn))
}

/// Garante o estado (UF) e todo seu grafo institucional (Governo, Secretarias LOA, Assembleia,
/// MP Estadual, Defensoria, Controladoria, TCE e TJ com inércia judicial).
pub fn ensure_state_scaffolding_db(db: &impl SqlExec, st: &StateDef) -> StoreResult<String> {
    let now = utc_now_iso();
    let uf_low = st.uf.to_lowercase();
    let state_tid = format!("br-{uf_low}");
    let meta_json = json!({"uf": st.uf, "region": st.region, "capital": st.capital}).to_string();

    db.execute(
        "INSERT INTO territories (
            id, parent_id, level, name, ibge_code, geometry_ref,
            centroid_lat, centroid_lon, metadata_json, created_at
         ) VALUES (?1, 'br', 'state', ?2, ?3, NULL, ?4, ?5, ?6, ?7)
         ON CONFLICT DO NOTHING",
        &[
            SqlParam::from(state_tid.as_str()),
            SqlParam::from(st.name),
            SqlParam::from(st.ibge_code),
            SqlParam::Float(st.lat),
            SqlParam::Float(st.lon),
            SqlParam::from(meta_json.as_str()),
            SqlParam::from(now.as_str()),
        ],
    )?;

    // Se for PE e já possui o grafo detalhado do piloto, garante apenas policy_domain_code nas unidades
    let gov_id = format!("governo-{uf_low}");
    let leg_id = format!("legislativo-{uf_low}");
    let mp_id = format!("mp-{uf_low}");
    let dpe_id = format!("dpe-{uf_low}");
    let cge_id = format!("cge-{uf_low}");
    let tce_id = format!("tce-{uf_low}");
    let tj_id = format!("tj-{uf_low}");

    #[allow(clippy::type_complexity)]
    let units: Vec<(String, Option<String>, String, &str, &str, i64, i64, Option<&str>)> = vec![
        (gov_id.clone(), None, format!("Governo do Estado — {}", st.name), "executive", "executive_head", 1, 15, None),
        (format!("sec-educ-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Educação ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("educacao")),
        (format!("sec-saude-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Saúde ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("saude")),
        (format!("sec-dh-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Justiça, Direitos Humanos e Assistência ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("assistencia_social,infancia_juventude")),
        (format!("sec-cult-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Cultura e Esportes ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("cultura_esporte_lazer")),
        (format!("sec-infra-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Infraestrutura e Saneamento ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("infraestrutura_saneamento_habitacao,mobilidade_transporte")),
        (format!("sec-seg-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Segurança Pública ({})", st.uf), "executive", "secretariat_or_ministry", 1, 10, Some("seguranca_ordem_publica")),
        (format!("sec-amb-{uf_low}"), Some(gov_id.clone()), format!("Órgão Estadual de Meio Ambiente e Defesa Civil ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("meio_ambiente_defesa_civil")),
        (format!("sec-plan-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Planejamento e Fazenda ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("orcamento_integridade_administracao")),
        (leg_id.clone(), None, format!("Assembleia Legislativa — {} ({})", st.leg_house, st.uf), "legislative", "legislative_house", 1, 15, None),
        (format!("comissao-est-{uf_low}"), Some(leg_id.clone()), format!("Comissões Temáticas e Direitos Humanos ({})", st.leg_house), "legislative", "legislative_committee", 1, 15, None),
        (mp_id.clone(), None, format!("Ministério Público do Estado — {} ({})", st.mp_acronym, st.name), "public_prosecutor", "prosecutor_office", 1, 15, None),
        (dpe_id.clone(), None, format!("Defensoria Pública Estadual — {} ({})", st.dpe_acronym, st.name), "public_defender", "defender_nucleus", 1, 15, None),
        (cge_id.clone(), None, format!("Controladoria-Geral do Estado ({})", st.uf), "audit_and_control", "comptroller_or_ombudsman", 1, 15, None),
        (tce_id.clone(), None, format!("Tribunal de Contas — {} ({})", st.tce_acronym, st.name), "audit_and_control", "audit_court", 1, 20, None),
        (tj_id.clone(), None, format!("Tribunal de Justiça — {} ({})", st.tj_acronym, st.name), "judiciary", "judicial_court_or_vara", 0, 30, None),
    ];

    // Para PE, não sobrescreve os IDs detalhados já existentes, mas garante cobertura caso seja banco limpo
    let pe_already_detailed = st.uf == "PE"
        && db
            .query_opt("SELECT 1 FROM authority_units WHERE id = 'see-pe' LIMIT 1", &[])?
            .is_some();

    if !pe_already_detailed {
        for (id, parent, name, branch, kind, disp, sla, dom) in units {
            db.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    official_channels_json, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'state', ?6, ?7, ?8, '{}', 1, ?9)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(id.as_str()),
                    SqlParam::from(parent.as_deref()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(branch),
                    SqlParam::from(kind),
                    SqlParam::Int(disp),
                    SqlParam::Int(sla),
                    SqlParam::from(dom),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            db.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'primary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(id.as_str()), SqlParam::from(state_tid.as_str())],
            )?;
        }
    }

    Ok(state_tid)
}

/// Wrapper compatível SQLite para `ensure_state_scaffolding_db`.
pub fn ensure_state_scaffolding(conn: &Connection, st: &StateDef) -> StoreResult<String> {
    ensure_state_scaffolding_db(&SqliteConnRef(conn), st)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateMunicipalityReport {
    pub territory_id: String,
    pub ibge_code: String,
    pub name: String,
    pub uf: String,
    pub state_name: String,
    pub already_active: bool,
    pub ibge_live: bool,
    pub subregions_count: usize,
    pub facilities_count: usize,
    pub authorities_count: usize,
    pub population_total: f64,
    pub geojson_path: String,
}

#[derive(Debug, Clone)]
pub struct ActivateMunicipalityInput {
    pub ibge_code: Option<String>,
    pub name: Option<String>,
    pub uf: Option<String>,
    pub online: bool,
}

struct RemoteCitySnapshot {
    live: bool,
    ibge_code: String,
    name: String,
    uf: String,
    population: f64,
    has_official_pop: bool,
    households: f64,
    districts: Vec<(String, String)>, // (ibge_code, name)
    geojson: Option<Value>,
}

async fn fetch_ibge_city_snapshot(
    ibge_code: &str,
    fallback_name: &str,
    fallback_uf: &str,
    fallback_pop: f64,
    online: bool,
) -> RemoteCitySnapshot {
    let mut snap = RemoteCitySnapshot {
        live: false,
        ibge_code: String::from(ibge_code),
        name: String::from(fallback_name),
        uf: String::from(fallback_uf),
        population: fallback_pop,
        has_official_pop: false,
        households: (fallback_pop / 2.85).round(),
        districts: Vec::new(),
        geojson: None,
    };

    if !online || ibge_code.len() != 7 {
        return snap;
    }

    let Ok(client) = build_http_client(6) else {
        return snap;
    };

    // 1. Metadados oficiais do município no IBGE
    let meta_url = format!(
        "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}"
    );
    if let Ok(resp) = client.get(&meta_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
    {
        if let Some(n) = v.get("nome").and_then(Value::as_str) {
            snap.name = n.to_owned();
            snap.live = true;
        }
        if let Some(u) = v
            .pointer("/microrregiao/mesorregiao/UF/sigla")
            .or_else(|| v.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"))
            .and_then(Value::as_str)
        {
            snap.uf = u.to_uppercase();
        }
    }

    // 2. Subdistritos (capitais/metrópoles) ou Distritos
    let sub_url = format!(
        "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}/subdistritos"
    );
    if let Ok(resp) = client.get(&sub_url).send().await
        && resp.status().is_success()
        && let Ok(Value::Array(arr)) = resp.json::<Value>().await
        && arr.len() > 1
    {
        for item in arr.into_iter().take(40) {
            if let (Some(id), Some(nome)) = (
                item.get("id").map(|v| v.to_string().trim_matches('"').to_owned()),
                item.get("nome").and_then(Value::as_str),
            ) {
                snap.districts.push((id, nome.to_owned()));
            }
        }
    }
    if snap.districts.is_empty() {
        let dist_url = format!(
            "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}/distritos"
        );
        if let Ok(resp) = client.get(&dist_url).send().await
            && resp.status().is_success()
            && let Ok(Value::Array(arr)) = resp.json::<Value>().await
            && arr.len() > 1
        {
            for item in arr.into_iter().take(32) {
                if let (Some(id), Some(nome)) = (
                    item.get("id").map(|v| v.to_string().trim_matches('"').to_owned()),
                    item.get("nome").and_then(Value::as_str),
                ) {
                    snap.districts.push((id, nome.to_owned()));
                }
            }
        }
    }

    // 3. Censo 2022 População
    let pop_url = format!(
        "https://servicodados.ibge.gov.br/api/v3/agregados/4714/periodos/2022/variaveis/93?localidades=N6[{ibge_code}]"
    );
    if let Ok(resp) = client.get(&pop_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
        && let Some(s) = v
            .pointer("/0/resultados/0/series/0/serie/2022")
            .and_then(Value::as_str)
        && let Ok(p) = s.parse::<f64>()
        && p > 0.0
    {
        snap.population = p;
        snap.has_official_pop = true;
        snap.households = (p / 2.85).round();
        snap.live = true;
    }

    // 4. Malha GeoJSON oficial do IBGE (município)
    let malha_url = format!(
        "https://servicodados.ibge.gov.br/api/v3/malhas/municipios/{ibge_code}?formato=application/vnd.geo+json&qualidade=minima"
    );
    if let Ok(resp) = client.get(&malha_url).send().await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<Value>().await
        && v.get("type").and_then(Value::as_str) == Some("FeatureCollection")
    {
        snap.geojson = Some(v);
        snap.live = true;
    }

    snap
}

fn compute_geojson_centroid(geojson: &Value) -> Option<(f64, f64)> {
    let mut sum_lat = 0.0_f64;
    let mut sum_lon = 0.0_f64;
    let mut cnt = 0_usize;

    fn walk(v: &Value, sum_lat: &mut f64, sum_lon: &mut f64, cnt: &mut usize) {
        if let Some(arr) = v.as_array() {
            if arr.len() >= 2
                && let (Some(lon), Some(lat)) = (arr[0].as_f64(), arr[1].as_f64())
            {
                *sum_lon += lon;
                *sum_lat += lat;
                *cnt += 1;
                return;
            }
            for item in arr {
                walk(item, sum_lat, sum_lon, cnt);
            }
        } else if let Some(obj) = v.as_object() {
            for val in obj.values() {
                walk(val, sum_lat, sum_lon, cnt);
            }
        }
    }

    walk(geojson, &mut sum_lat, &mut sum_lon, &mut cnt);
    if cnt == 0 {
        None
    } else {
        Some((
            ((sum_lat / cnt as f64) * 10_000.0).round() / 10_000.0,
            ((sum_lon / cnt as f64) * 10_000.0).round() / 10_000.0,
        ))
    }
}

/// Ativa e provisiona **qualquer município brasileiro** sob demanda (por código IBGE ou nome+UF).
pub async fn activate_municipality(
    db_path: &Path,
    static_dir: &Path,
    input: &ActivateMunicipalityInput,
) -> StoreResult<ActivateMunicipalityReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    activate_municipality_db(&db, static_dir, input).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `activate_municipality`.
pub async fn activate_municipality_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    input: &ActivateMunicipalityInput,
) -> StoreResult<ActivateMunicipalityReport> {
    // 1. Resolve (ibge_code, name, uf, lat, lon, approx_pop) no catálogo/fallback
    let (ibge_code, base_name, base_uf, fallback_lat, fallback_lon, fallback_pop) = {
        db.init_schema()?;
        seed_fallback_municipalities_catalog_db(db)?;

        if let Some(ref code) = input.ibge_code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let cat: Option<(String, String, Option<f64>, Option<f64>)> = db
                .query_opt(
                    "SELECT name, uf, centroid_lat, centroid_lon FROM municipalities_catalog WHERE ibge_code = ?1",
                    &[SqlParam::from(*code)],
                )?
                .map(|r| -> StoreResult<_> {
                    Ok((
                        r.get_string(0)?,
                        r.get_string(1)?,
                        r.get_opt_f64(2)?,
                        r.get_opt_f64(3)?,
                    ))
                })
                .transpose()?;
            if let Some((n, u, clat, clon)) = cat {
                let st = find_state_by_uf(&u);
                let pop = BRAZIL_STATES
                    .iter()
                    .find(|s| s.capital_ibge == *code)
                    .map(|s| s.capital_pop)
                    .or_else(|| {
                        EXTRA_HUB_CITIES
                            .iter()
                            .find(|c| c.0 == *code)
                            .map(|c| c.5)
                    })
                    .unwrap_or(85_000.0);
                (
                    (*code).to_owned(),
                    n,
                    u,
                    clat.or_else(|| st.map(|s| s.lat)).unwrap_or(-14.235),
                    clon.or_else(|| st.map(|s| s.lon)).unwrap_or(-51.925),
                    pop,
                )
            } else {
                let st = find_state_by_ibge_prefix(code).ok_or_else(|| {
                    StoreError::BadRequest(format!(
                        "Código IBGE inválido ou não encontrado: {code}"
                    ))
                })?;
                let n = input
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("Município {code}"));
                (
                    (*code).to_owned(),
                    n,
                    st.uf.to_owned(),
                    st.lat,
                    st.lon,
                    65_000.0,
                )
            }
        } else if let Some(ref raw_name) = input.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_pt_ascii(raw_name);
            let like_pat = format!("%{norm}%");
            let uf_filter = input
                .uf
                .as_deref()
                .map(|u| u.trim().to_uppercase())
                .filter(|s| !s.is_empty());

            #[allow(clippy::type_complexity)]
            let row: Option<(String, String, String, Option<f64>, Option<f64>)> =
                if let Some(ref uf) = uf_filter {
                    db.query_opt(
                        "SELECT ibge_code, name, uf, centroid_lat, centroid_lon
                         FROM municipalities_catalog
                         WHERE (normalized_name = ?1 OR normalized_name LIKE ?2) AND uf = ?3
                         ORDER BY CASE WHEN normalized_name = ?1 THEN 0 ELSE 1 END LIMIT 1",
                        &[
                            SqlParam::from(norm.as_str()),
                            SqlParam::from(like_pat.as_str()),
                            SqlParam::from(uf.as_str()),
                        ],
                    )?
                    .map(|r| -> StoreResult<_> {
                        Ok((
                            r.get_string(0)?,
                            r.get_string(1)?,
                            r.get_string(2)?,
                            r.get_opt_f64(3)?,
                            r.get_opt_f64(4)?,
                        ))
                    })
                    .transpose()?
                } else {
                    db.query_opt(
                        "SELECT ibge_code, name, uf, centroid_lat, centroid_lon
                         FROM municipalities_catalog
                         WHERE normalized_name = ?1 OR normalized_name LIKE ?2
                         ORDER BY CASE WHEN normalized_name = ?1 THEN 0 ELSE 1 END LIMIT 1",
                        &[
                            SqlParam::from(norm.as_str()),
                            SqlParam::from(like_pat.as_str()),
                        ],
                    )?
                    .map(|r| -> StoreResult<_> {
                        Ok((
                            r.get_string(0)?,
                            r.get_string(1)?,
                            r.get_string(2)?,
                            r.get_opt_f64(3)?,
                            r.get_opt_f64(4)?,
                        ))
                    })
                    .transpose()?
                };

            if let Some((code, n, u, clat, clon)) = row {
                let st = find_state_by_uf(&u);
                let pop = BRAZIL_STATES
                    .iter()
                    .find(|s| s.capital_ibge == code)
                    .map(|s| s.capital_pop)
                    .or_else(|| EXTRA_HUB_CITIES.iter().find(|c| c.0 == code).map(|c| c.5))
                    .unwrap_or(85_000.0);
                (
                    code,
                    n,
                    u,
                    clat.or_else(|| st.map(|s| s.lat)).unwrap_or(-14.235),
                    clon.or_else(|| st.map(|s| s.lon)).unwrap_or(-51.925),
                    pop,
                )
            } else {
                let uf = uf_filter.ok_or_else(|| {
                    StoreError::BadRequest(format!(
                        "Município '{raw_name}' não encontrado no cache local. Informe também a UF (ex.: 'SP', 'MG', 'BA') ou o código IBGE."
                    ))
                })?;
                let st = find_state_by_uf(&uf).ok_or_else(|| {
                    StoreError::BadRequest(format!("UF brasileira inválida: {uf}"))
                })?;
                let synth_code = format!(
                    "{}{:05}",
                    st.ibge_code,
                    (capiba_core::sha256::sha256(format!("{uf}:{norm}").as_bytes())[0] as u32
                        * 256
                        + capiba_core::sha256::sha256(format!("{uf}:{norm}").as_bytes())[1] as u32)
                        % 99_999
                );
                (synth_code, (*raw_name).to_owned(), uf, st.lat, st.lon, 55_000.0)
            }
        } else {
            return Err(StoreError::BadRequest(String::from(
                "Informe ibge_code ou name (+ uf) para ativar o município.",
            )));
        }
    };

    let pre_st = find_state_by_uf(&base_uf).ok_or_else(|| {
        StoreError::BadRequest(format!("UF inválida para o município: {base_uf}"))
    })?;
    let pre_tid = format!("br-{}-{}", pre_st.uf.to_lowercase(), slugify(&base_name));

    // Caminho rápido local: verifica se já está totalmente ativo OU já tem Censo 2022 + malha estadual local
    let (local_has_pop, local_has_state_geo) = {
        let existing_fast: Option<(String, String, bool)> = db
            .query_opt(
                "SELECT t.id, t.name,
                        EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id)
                 FROM territories t
                 WHERE t.id = ?1 OR (t.ibge_code = ?2 AND t.level = 'municipality')
                 LIMIT 1",
                &[SqlParam::from(pre_tid.as_str()), SqlParam::from(ibge_code.as_str())],
            )?
            .map(|r| -> StoreResult<_> {
                Ok((r.get_string(0)?, r.get_string(1)?, r.get_bool(2)?))
            })
            .transpose()?;

        if let Some((existing_id, existing_name, true)) = existing_fast
            && crate::national::city_detail::municipality_has_full_detail_db(db, &existing_id)?
        {
            ensure_national_foundation_db(db)?;
            ensure_state_scaffolding_db(db, pre_st)?;
            let sub_cnt: i64 = db
                .query_opt(
                    "SELECT COUNT(*) FROM territories WHERE parent_id = ?1 AND level = 'rpa_or_district'",
                    &[SqlParam::from(existing_id.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            let fac_cnt: i64 = db
                .query_opt(
                    "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
                     SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM s)",
                    &[SqlParam::from(existing_id.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            let auth_cnt: i64 = db
                .query_opt(
                    "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
                     SELECT COUNT(DISTINCT authority_unit_id) FROM authority_territories WHERE territory_id IN (SELECT id FROM s)",
                    &[SqlParam::from(existing_id.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            let pop_val: f64 = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'populacao_total'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(existing_id.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .map(crate::common::unscale_metric_x10000)
                .unwrap_or(fallback_pop);
            let geo_path_str = static_dir
                .join("municipalities")
                .join(format!("{existing_id}.geojson"))
                .display()
                .to_string();
            return Ok(ActivateMunicipalityReport {
                territory_id: existing_id,
                ibge_code,
                name: existing_name,
                uf: String::from(pre_st.uf),
                state_name: String::from(pre_st.name),
                already_active: true,
                ibge_live: false,
                subregions_count: sub_cnt as usize,
                facilities_count: fac_cnt as usize,
                authorities_count: auth_cnt as usize,
                population_total: pop_val,
                geojson_path: geo_path_str,
            });
        }

        let has_pop: bool = db
            .query_opt(
                "SELECT EXISTS(SELECT 1 FROM territory_indicators WHERE territory_id = ?1 AND metric_key = 'populacao_total')",
                &[SqlParam::from(pre_tid.as_str())],
            )?
            .map(|r| r.get_bool(0))
            .transpose()?
            .unwrap_or(false);
        let has_geo = static_dir
            .join("states")
            .join(format!("br-{}.geojson", pre_st.uf.to_lowercase()))
            .exists();
        (has_pop, has_geo)
    };

    // 2. Coleta dados vivos do IBGE apenas quando online e ainda não pre-carregado na base nacional
    let fetch_online = input.online && !(local_has_pop && local_has_state_geo);
    let snap = fetch_ibge_city_snapshot(
        &ibge_code,
        &base_name,
        &base_uf,
        fallback_pop,
        fetch_online,
    )
    .await;

    let st = find_state_by_uf(&snap.uf).ok_or_else(|| {
        StoreError::BadRequest(format!("UF inválida para o município: {}", snap.uf))
    })?;
    let uf_low = st.uf.to_lowercase();
    let city_slug = slugify(&snap.name);
    let mun_tid = format!("br-{uf_low}-{city_slug}");

    let (lat, lon) = snap
        .geojson
        .as_ref()
        .and_then(compute_geojson_centroid)
        .unwrap_or((fallback_lat, fallback_lon));

    // Verifica se o município já está com detalhamento completo; caso contrário provisiona fundação municipal
    let existing: Option<(String, bool, Option<f64>, Option<f64>)> = db
        .query_opt(
            "SELECT t.id,
                    EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id) AS has_auth,
                    t.centroid_lat, t.centroid_lon
             FROM territories t
             WHERE t.id = ?1 OR (t.ibge_code = ?2 AND t.level = 'municipality')
             LIMIT 1",
            &[SqlParam::from(mun_tid.as_str()), SqlParam::from(snap.ibge_code.as_str())],
        )?
        .map(|r| -> StoreResult<_> {
            Ok((
                r.get_string(0)?,
                r.get_bool(1)?,
                r.get_opt_f64(2)?,
                r.get_opt_f64(3)?,
            ))
        })
        .transpose()?;

    let mun_dir = static_dir.join("municipalities");
    let _ = std::fs::create_dir_all(&mun_dir);
    let geo_file = mun_dir.join(format!("{mun_tid}.geojson"));

    if let Some((ref existing_id, true, _, _)) = existing
        && crate::national::city_detail::municipality_has_full_detail_db(db, existing_id)?
    {
        // Já possui detalhamento completo (ex.: Recife ou cidade já enriquecida)
        ensure_national_foundation_db(db)?;
        ensure_state_scaffolding_db(db, st)?;
        let sub_cnt: i64 = db
            .query_opt(
                "SELECT COUNT(*) FROM territories WHERE parent_id = ?1 AND level = 'rpa_or_district'",
                &[SqlParam::from(existing_id.as_str())],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        let fac_cnt: i64 = db
            .query_opt(
                "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
                 SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM s)",
                &[SqlParam::from(existing_id.as_str())],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        let auth_cnt: i64 = db
            .query_opt(
                "WITH RECURSIVE s(id) AS (SELECT id FROM territories WHERE id = ?1 UNION ALL SELECT t.id FROM territories t JOIN s ON t.parent_id = s.id)
                 SELECT COUNT(DISTINCT authority_unit_id) FROM authority_territories WHERE territory_id IN (SELECT id FROM s)",
                &[SqlParam::from(existing_id.as_str())],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        let geo_path_str = geo_file.display().to_string();
        return Ok(ActivateMunicipalityReport {
            territory_id: existing_id.clone(),
            ibge_code: snap.ibge_code,
            name: snap.name,
            uf: String::from(st.uf),
            state_name: String::from(st.name),
            already_active: true,
            ibge_live: snap.live,
            subregions_count: sub_cnt as usize,
            facilities_count: fac_cnt as usize,
            authorities_count: auth_cnt as usize,
            population_total: snap.population,
            geojson_path: geo_path_str,
        });
    }

    // Se o território já existia na base nacional (com centroide real e Censo 2022), reaproveita seus dados!
    let (lat, lon) = match existing {
        Some((_, _, Some(elat), Some(elon))) => (elat, elon),
        _ => (lat, lon),
    };
    let existing_pop: Option<f64> = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'populacao_total'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(mun_tid.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .map(crate::common::unscale_metric_x10000);
    let existing_dom: Option<f64> = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'domicilios_ocupados'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(mun_tid.as_str())],
        )?
        .map(|r| r.get_i64(0))
        .transpose()?
        .map(crate::common::unscale_metric_x10000);
    let final_pop = if snap.live {
        snap.population
    } else {
        existing_pop.unwrap_or(snap.population)
    };
    let final_dom = if snap.live {
        snap.households
    } else {
        existing_dom.unwrap_or_else(|| (final_pop / 2.85).round())
    };
    let snap = RemoteCitySnapshot {
        population: final_pop,
        households: final_dom,
        ..snap
    };

    // 3. Provisionamento completo e atômico do novo município brasileiro!
    let now = utc_now_iso();
    let pop = snap.population.max(1_000.0);
    let households = snap.households;

    db.in_transaction(|tx| -> StoreResult<()> {
        ensure_national_foundation_db(tx)?;
        let state_tid = ensure_state_scaffolding_db(tx, st)?;
        upsert_catalog_entry_db(
            tx,
            &snap.ibge_code,
            &snap.name,
            st.uf,
            st.name,
            st.region,
            Some(lat),
            Some(lon),
            &now,
        )?;

        let geo_rel_ref = format!("data/static/municipalities/{mun_tid}.geojson");
        let meta_json = json!({
            "uf": st.uf,
            "state_name": st.name,
            "region": st.region,
        })
        .to_string();

        // Município (idempotente se já veio do ETL nacional dos 5.570 municípios)
        tx.execute(
            "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, 'municipality', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                geometry_ref = EXCLUDED.geometry_ref,
                centroid_lat = COALESCE(territories.centroid_lat, EXCLUDED.centroid_lat),
                centroid_lon = COALESCE(territories.centroid_lon, EXCLUDED.centroid_lon),
                metadata_json = EXCLUDED.metadata_json",
            &[
                SqlParam::from(mun_tid.as_str()),
                SqlParam::from(state_tid.as_str()),
                SqlParam::from(snap.name.as_str()),
                SqlParam::from(snap.ibge_code.as_str()),
                SqlParam::from(geo_rel_ref.as_str()),
                SqlParam::Float(lat),
                SqlParam::Float(lon),
                SqlParam::from(meta_json.as_str()),
                SqlParam::from(now.as_str()),
            ],
        )?;

        // Persiste Censo 2022 oficial quando veio de Agregados 4714 ou catálogo oficial de capitais/polos IBGE
        let known_censo_pop = snap.has_official_pop
            || BRAZIL_STATES
                .iter()
                .any(|s| s.capital_ibge == snap.ibge_code)
            || EXTRA_HUB_CITIES.iter().any(|c| c.0 == snap.ibge_code);
        if existing_pop.is_none() && known_censo_pop && snap.population > 0.0 {
            tx.execute(
                "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year,
                    source_name, source_url, updated_at
                 ) VALUES (?1, 'populacao_total', ?2, 'hab', 2022,
                           'IBGE Censo Demográfico 2022 (Tabela 4714)',
                           'https://servicodados.ibge.gov.br/api/v3/agregados/4714', ?3)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(mun_tid.as_str()),
                    SqlParam::Int(crate::common::scale_metric_x10000(snap.population)),
                    SqlParam::from(now.as_str()),
                ],
            )?;
        }

        // Grafo Institucional Municipal completo (3 Poderes + MP + Controle + Conselhos + CT)
        let key = format!("{uf_low}-{city_slug}");
        let pref_id = format!("prefeitura-{key}");
        let camara_id = format!("camara-{key}");
        let cmdca_id = format!("cmdca-{key}");
        let ct_id = format!("ct-{key}-sede");
        let sec_educ = format!("sec-educ-{key}");
        let sec_saude = format!("sec-saude-{key}");
        let sec_suas = format!("sec-suas-{key}");
        let sec_cult = format!("sec-cult-{key}");
        let sec_infra = format!("sec-infra-{key}");
        let sec_mob = format!("sec-mob-{key}");
        let sec_seg = format!("sec-seg-{key}");
        let sec_amb = format!("sec-amb-{key}");
        let sec_plan = format!("sec-plan-{key}");
        let cgm_id = format!("cgm-{key}");
        let com_cam = format!("comissao-camara-{key}");
        let mp_com = format!("mp-comarca-{key}");
        let vara_com = format!("vara-comarca-{key}");

        #[allow(clippy::type_complexity)]
        let mun_units: Vec<(String, Option<String>, String, &str, &str, &str, i64, i64, Option<&str>)> = vec![
            (pref_id.clone(), None, format!("Prefeitura Municipal de {} ({})", snap.name, st.uf), "executive", "executive_head", "municipal", 1, 15, None),
            (sec_educ.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Educação de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("educacao")),
            (sec_saude.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Saúde de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("saude")),
            (sec_suas.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Assistência Social e Direitos Humanos de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("assistencia_social,infancia_juventude")),
            (sec_cult.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Cultura, Esporte e Lazer de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 15, Some("cultura_esporte_lazer")),
            (sec_infra.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Obras, Saneamento e Habitação de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("infraestrutura_saneamento_habitacao")),
            (sec_mob.clone(), Some(pref_id.clone()), format!("Órgão Municipal de Mobilidade e Trânsito de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("mobilidade_transporte")),
            (sec_seg.clone(), Some(pref_id.clone()), format!("Secretaria de Segurança Cidadã / Guarda Municipal de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 10, Some("seguranca_ordem_publica")),
            (sec_amb.clone(), Some(pref_id.clone()), format!("Secretaria de Meio Ambiente e Defesa Civil de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 5, Some("meio_ambiente_defesa_civil")),
            (sec_plan.clone(), Some(pref_id.clone()), format!("Secretaria Municipal de Planejamento e Orçamento de {}", snap.name), "executive", "secretariat_or_ministry", "municipal", 1, 15, Some("orcamento_integridade_administracao")),
            (cmdca_id.clone(), None, format!("CMDCA — Conselho Municipal dos Direitos da Criança e do Adolescente de {}", snap.name), "participatory_council", "rights_or_policy_council", "municipal", 1, 10, Some("infancia_juventude")),
            (ct_id.clone(), Some(cmdca_id.clone()), format!("Conselho Tutelar de {} ({})", snap.name, st.uf), "participatory_council", "tutelary_council", "sub_municipal", 1, 7, None),
            (cgm_id.clone(), None, format!("Controladoria e Ouvidoria-Geral do Município de {}", snap.name), "audit_and_control", "comptroller_or_ombudsman", "municipal", 1, 15, None),
            (camara_id.clone(), None, format!("Câmara Municipal de {} ({})", snap.name, st.uf), "legislative", "legislative_house", "municipal", 1, 15, None),
            (com_cam.clone(), Some(camara_id.clone()), format!("Comissões Permanentes da Câmara Municipal de {}", snap.name), "legislative", "legislative_committee", "municipal", 1, 15, None),
            (mp_com.clone(), None, format!("Promotoria de Justiça da Comarca de {} ({})", snap.name, st.mp_acronym), "public_prosecutor", "prosecutor_office", "municipal", 1, 15, None),
            (vara_com.clone(), None, format!("Vara da Fazenda Pública e Infância da Comarca de {} ({})", snap.name, st.tj_acronym), "judiciary", "judicial_court_or_vara", "municipal", 0, 30, None),
        ];

        for (id, parent, name, branch, kind, scope, disp, sla, dom) in mun_units {
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    official_channels_json, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '{}', 1, ?10)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(id.as_str()),
                    SqlParam::from(parent.as_deref()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(branch),
                    SqlParam::from(kind),
                    SqlParam::from(scope),
                    SqlParam::Int(disp),
                    SqlParam::Int(sla),
                    SqlParam::from(dom),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'primary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(id.as_str()), SqlParam::from(mun_tid.as_str())],
            )?;
        }
        Ok(())
    })?;

    // 4. Detalhamento completo nível Recife (subregiões clicáveis, bairros IBGE/CNES, 12 indicadores
    //    por região, rede de equipamentos + CNES real, CTs regionais, orgs comunitárias, mandatos +
    //    votos por região, LOA real SICONFI e 5 contratos vinculados Sistema 3*)
    let enriched = crate::national::city_detail::enrich_municipality_full_detail_db(
        db,
        &crate::national::city_detail::EnrichCityParams {
            mun_tid: &mun_tid,
            ibge_code: &snap.ibge_code,
            city_name: &snap.name,
            st,
            center_lat: lat,
            center_lon: lon,
            population: pop,
            households,
            online: input.online,
            static_dir,
            preloaded_divisions: None,
        },
    )
    .await?;

    // Evento de auditoria no ledger append-only
    let payload = json!({
        "ibge_code": snap.ibge_code,
        "name": snap.name,
        "uf": st.uf,
        "ibge_live": snap.live,
        "siconfi_live": enriched.siconfi_live,
        "cnes_live_count": enriched.cnes_live_count,
        "subregions_count": enriched.subregions_count,
        "neighborhoods_count": enriched.neighborhoods_count,
        "facilities_count": enriched.facilities_count,
        "authorities_count": enriched.authorities_count,
        "loa_rows_count": enriched.loa_rows_count,
        "contracts_count": enriched.contracts_count,
        "population_total": pop,
    });
    db.in_transaction(|tx_log| {
        append_event_tx(
            tx_log,
            "municipality_activated",
            &mun_tid,
            &payload,
            Some(&now),
        )?;
        Ok(())
    })?;

    Ok(ActivateMunicipalityReport {
        territory_id: mun_tid,
        ibge_code: snap.ibge_code,
        name: snap.name,
        uf: String::from(st.uf),
        state_name: String::from(st.name),
        already_active: false,
        ibge_live: snap.live || enriched.siconfi_live || enriched.cnes_live_count > 0,
        subregions_count: enriched.subregions_count,
        facilities_count: enriched.facilities_count,
        authorities_count: enriched.authorities_count,
        population_total: pop,
        geojson_path: enriched.geojson_path,
    })
}

/// Geocodificação reversa apenas em nível municipal (zoom=10) para cidades do interior
/// cujos centroides ainda não estejam no cache local. Jamais grava coordenadas em disco ou log.
pub async fn reverse_lookup_brazil_city(lat: f64, lon: f64) -> Option<(String, String)> {
    // Recorte aproximado do território brasileiro (lat -34..+6, lon -74..-32)
    if !(-34.5..=6.0).contains(&lat) || !(-74.5..=-32.0).contains(&lon) {
        return None;
    }
    let client = build_http_client(4).ok()?;

    // Arredonda para ~1 km (2 casas decimais) antes da consulta externa por privacidade!
    let lat_coarse = (lat * 100.0).round() / 100.0;
    let lon_coarse = (lon * 100.0).round() / 100.0;
    let url = format!(
        "https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat_coarse}&lon={lon_coarse}&zoom=10&addressdetails=1&accept-language=pt-BR"
    );
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let addr = val.get("address")?;
    if addr.get("country_code").and_then(Value::as_str) != Some("br") {
        return None;
    }
    let city = addr
        .get("city")
        .or_else(|| addr.get("town"))
        .or_else(|| addr.get("municipality"))
        .or_else(|| addr.get("village"))
        .and_then(Value::as_str)?
        .trim()
        .to_owned();

    // Extrai UF de ISO3166-2-lvl4 ("BR-PE" -> "PE") ou pelo nome do estado
    let uf = addr
        .get("ISO3166-2-lvl4")
        .and_then(Value::as_str)
        .and_then(|code| code.strip_prefix("BR-"))
        .map(str::to_uppercase)
        .or_else(|| {
            let st_name = addr.get("state").and_then(Value::as_str)?;
            let norm = normalize_pt_ascii(st_name);
            BRAZIL_STATES
                .iter()
                .find(|s| normalize_pt_ascii(s.name) == norm)
                .map(|s| s.uf.to_owned())
        })?;

    find_state_by_uf(&uf)?;
    Some((city, uf))
}

/// Extrai o polígono oficial do IBGE de um município específico a partir do arquivo estadual
/// `data/static/states/br-{uf}.geojson` (gerado pelo ETL nacional).
pub fn extract_municipality_geojson_from_state(
    static_dir: &Path,
    uf: &str,
    ibge_code: &str,
    territory_id: &str,
    city_name: &str,
) -> Option<Value> {
    let state_file = static_dir
        .join("states")
        .join(format!("br-{}.geojson", uf.to_lowercase()));
    let raw = std::fs::read_to_string(state_file).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let features = val.get("features")?.as_array()?;
    for feat in features {
        let code = feat
            .pointer("/properties/codarea")
            .and_then(Value::as_str)
            .unwrap_or("");
        if code == ibge_code {
            let mut f = feat.clone();
            if let Some(obj) = f.as_object_mut() {
                obj.insert(String::from("id"), Value::String(territory_id.to_owned()));
                let props = obj
                    .entry(String::from("properties"))
                    .or_insert_with(|| json!({}));
                if let Some(pobj) = props.as_object_mut() {
                    pobj.insert(String::from("id"), Value::String(territory_id.to_owned()));
                    pobj.insert(
                        String::from("name"),
                        Value::String(format!("{city_name} ({})", uf.to_uppercase())),
                    );
                    pobj.insert(String::from("short_name"), Value::String(city_name.to_owned()));
                    pobj.insert(String::from("ibge_code"), Value::String(ibge_code.to_owned()));
                }
            }
            return Some(json!({
                "type": "FeatureCollection",
                "name": territory_id,
                "features": [f],
            }));
        }
    }
    None
}

/// População mínima padrão para ativação automática na base nacional (IBGE Censo 2022).
pub const DEFAULT_MIN_ACTIVATION_POPULATION: f64 = 100_000.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivatePopBatchReport {
    pub min_population: f64,
    pub total_matching: usize,
    pub already_active: usize,
    pub newly_activated: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NationalEtlReport {
    pub db_path: String,
    pub static_dir: String,
    pub zero_synthetic_policy: bool,
    pub states_count: usize,
    pub municipalities_catalog_count: usize,
    pub municipalities_territories_count: usize,
    pub municipalities_with_censo2022_pop: usize,
    pub municipalities_with_censo2022_households: usize,
    pub municipalities_with_censo2022_sanitation: usize,
    pub municipalities_with_censo2022_literacy: usize,
    pub municipalities_with_ibge_centroids: usize,
    pub ibge_divisions_municipalities: usize,
    pub ibge_official_bairros_count: usize,
    pub senators_ingested_count: usize,
    pub state_geojson_files_count: usize,
    pub pre_activated_capitals_count: usize,
    pub enriched_hub_cities_count: usize,
    pub activated_above_100k_count: usize,
    pub ledger_valid: bool,
    pub ledger_entries: usize,
    pub checkpoint_signature_scheme: Option<String>,
    pub lakehouse_sync: Option<crate::lakehouse_sync::LakehouseSyncReport>,
}

/// Ativa por padrão todos os municípios brasileiros cujo total populacional (IBGE Censo 2022)
/// seja maior ou igual a `min_population` (padrão: `100_000.0` habitantes).
pub async fn activate_municipalities_above_population(
    db_path: &Path,
    static_dir: &Path,
    min_population: f64,
    online: bool,
) -> StoreResult<ActivatePopBatchReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    activate_municipalities_above_population_db(&db, static_dir, min_population, online).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `activate_municipalities_above_population`.
pub async fn activate_municipalities_above_population_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    min_population: f64,
    online: bool,
) -> StoreResult<ActivatePopBatchReport> {
    struct TargetCity {
        tid: String,
        ibge_code: String,
        name: String,
        uf: String,
        already_active: bool,
    }

    let targets: Vec<TargetCity> = {
        db.init_schema()?;
        let min_pop_x10000 = crate::common::scale_metric_x10000(min_population);
        let rows = db.query_rows(
            "SELECT t.id, t.ibge_code, t.name, t.parent_id, t.metadata_json,
                    EXISTS(SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id) AS has_auth
             FROM territories t
             JOIN territory_indicators ti ON ti.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND ti.metric_key = 'populacao_total'
             GROUP BY t.id, t.ibge_code, t.name, t.parent_id, t.metadata_json
             HAVING MAX(ti.metric_value_x10000) >= ?1
             ORDER BY MAX(ti.metric_value_x10000) DESC, t.name ASC",
            &[SqlParam::Int(min_pop_x10000)],
        )?;
        let mut rows_out = Vec::new();
        for row in rows {
            let tid = row.get_string(0)?;
            let ibge_code = row.get_string(1)?;
            let name = row.get_string(2)?;
            let parent_id = row.get_opt_string(3)?;
            let meta_raw = row.get_string(4)?;
            let has_auth = row.get_bool(5)?;
            let uf = serde_json::from_str::<Value>(&meta_raw)
                .ok()
                .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_uppercase))
                .or_else(|| {
                    parent_id
                        .as_deref()
                        .and_then(|p| p.strip_prefix("br-"))
                        .filter(|s| s.len() == 2)
                        .map(str::to_uppercase)
                })
                .or_else(|| find_state_by_ibge_prefix(&ibge_code).map(|s| s.uf.to_owned()))
                .unwrap_or_else(|| String::from("BR"));
            let full = has_auth
                && crate::national::city_detail::municipality_has_full_detail_db(db, &tid)
                    .unwrap_or(false);
            rows_out.push(TargetCity {
                tid,
                ibge_code,
                name,
                uf,
                already_active: full,
            });
        }
        rows_out
    };

    let total_matching = targets.len();
    let mut already_active = 0_usize;
    let mut newly_activated = 0_usize;
    let mut failed = 0_usize;

    for target in targets {
        if target.already_active {
            already_active += 1;
            continue;
        }
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(target.ibge_code),
                name: Some(target.name),
                uf: Some(target.uf),
                online,
            },
        )
        .await;
        match res {
            Ok(rep) => {
                if rep.already_active {
                    already_active += 1;
                } else {
                    newly_activated += 1;
                }
            }
            Err(_) => {
                let _ = &target.tid;
                failed += 1;
            }
        }
    }

    if newly_activated > 0 {
        let now = utc_now_iso();
        let payload = json!({
            "min_population": min_population,
            "total_matching": total_matching,
            "already_active": already_active,
            "newly_activated": newly_activated,
            "failed": failed,
        });
        db.in_transaction(|tx| {
            append_event_tx(
                tx,
                "municipalities_population_batch_activated",
                "br",
                &payload,
                Some(&now),
            )?;
            Ok(())
        })?;
    }

    Ok(ActivatePopBatchReport {
        min_population,
        total_matching,
        already_active,
        newly_activated,
        failed,
    })
}

/// Constrói a **Base de Dados Nacional do Brasil** completa (27 UFs + até 5.571 municípios IBGE +
/// População oficial Censo 2022 + Malhas GeoJSON estaduais com centroides reais de todos os
/// municípios + todas as cidades ≥ 100 mil hab. e capitais pré-ativadas com grafo institucional +
/// checkpoint Merkle assinado em PQC híbrido `ed25519+ml-dsa-65`).
pub async fn run_national_brazil_etl(
    db_path: &Path,
    static_dir: &Path,
    online: bool,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir DB: {e}")))?;
    }
    let db = CivicSqlDb::open_sqlite(db_path)?;
    let label = db_path.display().to_string();
    run_national_brazil_etl_in(&db, &label, static_dir, online, signing_seed).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `run_national_brazil_etl`.
pub async fn run_national_brazil_etl_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    online: bool,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    let label = if db.is_postgres() {
        "postgres"
    } else {
        "sqlite"
    };
    run_national_brazil_etl_in(db, label, static_dir, online, signing_seed).await
}

async fn run_national_brazil_etl_in(
    db: &CivicSqlDb,
    db_label: &str,
    static_dir: &Path,
    online: bool,
    signing_seed: &str,
) -> StoreResult<NationalEtlReport> {
    // 1. Inicializa o schema e a fundação federativa nacional (zero dado sintético de piloto)
    std::fs::create_dir_all(static_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir static: {e}")))?;
    db.init_schema()?;
    ensure_national_foundation_db(db)?;

    let states_dir = static_dir.join("states");
    std::fs::create_dir_all(&states_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar dir states: {e}")))?;

    let mut ibge_cities: Vec<(String, String, String, String, String)> = Vec::new();
    let mut pop_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut dom_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut san_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut lit_by_ibge: HashMap<String, f64> = HashMap::new();
    let mut centroid_by_ibge: HashMap<String, (f64, f64)> = HashMap::new();
    let mut state_geo_files = 0_usize;

    // Baixa todos os 10.751 distritos e 646 subdistritos oficiais do IBGE em paralelo (2 chamadas)
    let ibge_divisions = crate::connectors::ibge::fetch_all_ibge_divisions(online).await;
    if !ibge_divisions.by_mun.is_empty() {
        let _ = ibge_divisions.save(static_dir);
    }

    if online && let Ok(client) = build_http_client(30) {
        // A. 5.570 municípios oficiais (IBGE Localidades)
        if let Ok(resp) = client.get(IBGE_ALL_MUNICIPALITIES_URL).send().await
            && resp.status().is_success()
            && let Ok(Value::Array(items)) = resp.json::<Value>().await
        {
            for item in items {
                let code = match item.get("id") {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => continue,
                };
                let Some(name) = item.get("nome").and_then(Value::as_str) else {
                    continue;
                };
                let uf = item
                    .pointer("/microrregiao/mesorregiao/UF/sigla")
                    .or_else(|| item.pointer("/regiao-imediata/regiao-intermediaria/UF/sigla"))
                    .and_then(Value::as_str)
                    .or_else(|| find_state_by_ibge_prefix(&code).map(|s| s.uf))
                    .unwrap_or("BR");
                let st = find_state_by_uf(uf);
                ibge_cities.push((
                    code,
                    name.to_owned(),
                    uf.to_uppercase(),
                    st.map(|s| s.name).unwrap_or(uf).to_owned(),
                    st.map(|s| s.region).unwrap_or("Brasil").to_owned(),
                ));
            }
        }

        // B. População + Domicílios Ocupados oficiais Censo 2022 de TODOS os 5.570 municípios em 2 chamadas!
        let pop_all_url = "https://servicodados.ibge.gov.br/api/v3/agregados/4714/periodos/2022/variaveis/93?localidades=N6[all]";
        if let Ok(resp) = client.get(pop_all_url).send().await
            && resp.status().is_success()
            && let Ok(v) = resp.json::<Value>().await
            && let Some(series) = v.pointer("/0/resultados/0/series").and_then(Value::as_array)
        {
            for item in series {
                if let (Some(id), Some(p_str)) = (
                    item.pointer("/localidade/id").and_then(Value::as_str),
                    item.pointer("/serie/2022").and_then(Value::as_str),
                ) && let Ok(p) = p_str.parse::<f64>()
                {
                    pop_by_ibge.insert(id.to_owned(), p);
                }
            }
        }

        let dom_all_url = "https://servicodados.ibge.gov.br/api/v3/agregados/4712/periodos/2022/variaveis/381?localidades=N6[all]";
        if let Ok(resp) = client.get(dom_all_url).send().await
            && resp.status().is_success()
            && let Ok(v) = resp.json::<Value>().await
            && let Some(series) = v.pointer("/0/resultados/0/series").and_then(Value::as_array)
        {
            for item in series {
                if let (Some(id), Some(d_str)) = (
                    item.pointer("/localidade/id").and_then(Value::as_str),
                    item.pointer("/serie/2022").and_then(Value::as_str),
                ) && let Ok(d) = d_str.parse::<f64>()
                {
                    dom_by_ibge.insert(id.to_owned(), d);
                }
            }
        }

        // B.3. Esgotamento sanitário adequado (%) REAL Censo 2022 (Tabela 6805, categoria 46290)
        let san_all_url = "https://servicodados.ibge.gov.br/api/v3/agregados/6805/periodos/2022/variaveis/1000381?localidades=N6[all]&classificacao=11558[46290]";
        if let Ok(resp) = client.get(san_all_url).send().await
            && resp.status().is_success()
            && let Ok(v) = resp.json::<Value>().await
            && let Some(series) = v.pointer("/0/resultados/0/series").and_then(Value::as_array)
        {
            for item in series {
                if let (Some(id), Some(s_str)) = (
                    item.pointer("/localidade/id").and_then(Value::as_str),
                    item.pointer("/serie/2022").and_then(Value::as_str),
                ) && let Ok(s) = s_str.parse::<f64>()
                {
                    san_by_ibge.insert(id.to_owned(), s);
                }
            }
        }

        // B.4. Taxa de alfabetização 15+ (%) REAL Censo 2022 (Tabela 9543, variável 2513)
        let lit_all_url = "https://servicodados.ibge.gov.br/api/v3/agregados/9543/periodos/2022/variaveis/2513?localidades=N6[all]";
        if let Ok(resp) = client.get(lit_all_url).send().await
            && resp.status().is_success()
            && let Ok(v) = resp.json::<Value>().await
            && let Some(series) = v.pointer("/0/resultados/0/series").and_then(Value::as_array)
        {
            for item in series {
                if let (Some(id), Some(l_str)) = (
                    item.pointer("/localidade/id").and_then(Value::as_str),
                    item.pointer("/serie/2022").and_then(Value::as_str),
                ) && let Ok(l) = l_str.parse::<f64>()
                {
                    lit_by_ibge.insert(id.to_owned(), l);
                }
            }
        }

        // C. Malhas estaduais IBGE (27 chamadas) -> polígonos reais + centroides reais de TODOS os 5.570 municípios!
        for st in BRAZIL_STATES {
            let url = format!(
                "https://servicodados.ibge.gov.br/api/v3/malhas/estados/{}?formato=application/vnd.geo+json&intrarregiao=municipio&qualidade=minima",
                st.ibge_code
            );
            if let Ok(resp) = client.get(&url).send().await
                && resp.status().is_success()
                && let Ok(raw_text) = resp.text().await
                && let Ok(val) = serde_json::from_str::<Value>(&raw_text)
                && let Some(features) = val.get("features").and_then(Value::as_array)
            {
                let out_path = states_dir.join(format!("br-{}.geojson", st.uf.to_lowercase()));
                if std::fs::write(&out_path, &raw_text).is_ok() {
                    state_geo_files += 1;
                }
                for feat in features {
                    if let Some(code) = feat.pointer("/properties/codarea").and_then(Value::as_str)
                        && let Some((clat, clon)) = compute_geojson_centroid(feat)
                    {
                        centroid_by_ibge.insert(code.to_owned(), (clat, clon));
                    }
                }
            }
        }
    }

    // Fallback offline se IBGE não respondeu
    if ibge_cities.is_empty() {
        for s in BRAZIL_STATES {
            ibge_cities.push((
                String::from(s.capital_ibge),
                String::from(s.capital),
                String::from(s.uf),
                String::from(s.name),
                String::from(s.region),
            ));
            pop_by_ibge.entry(String::from(s.capital_ibge)).or_insert(s.capital_pop);
            centroid_by_ibge
                .entry(String::from(s.capital_ibge))
                .or_insert((s.lat, s.lon));
        }
        for &(code, name, uf, lat, lon, pop) in EXTRA_HUB_CITIES {
            if let Some(st) = find_state_by_uf(uf) {
                ibge_cities.push((
                    String::from(code),
                    String::from(name),
                    String::from(st.uf),
                    String::from(st.name),
                    String::from(st.region),
                ));
                pop_by_ibge.entry(String::from(code)).or_insert(pop);
                centroid_by_ibge.entry(String::from(code)).or_insert((lat, lon));
            }
        }
    }

    // 2. Gravação atômica dos 27 estados + 5.570 municípios + indicadores Censo 2022
    let now = utc_now_iso();
    let mut mun_terr_inserted = 0_usize;

    db.in_transaction(|tx| -> StoreResult<()> {
        ensure_national_foundation_db(tx)?;
        for st in BRAZIL_STATES {
            ensure_state_scaffolding_db(tx, st)?;
        }

        let upsert_mun_sql = "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES (?1, ?2, 'municipality', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
                centroid_lat = COALESCE(EXCLUDED.centroid_lat, territories.centroid_lat),
                centroid_lon = COALESCE(EXCLUDED.centroid_lon, territories.centroid_lon)";
        let insert_ind_sql = "INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT DO NOTHING";

        for (code, name, uf, state_name, region_name) in &ibge_cities {
            let st_opt = find_state_by_uf(uf);
            let (clat, clon) = centroid_by_ibge
                .get(code)
                .copied()
                .or_else(|| {
                    BRAZIL_STATES
                        .iter()
                        .find(|s| s.capital_ibge == code)
                        .map(|s| (s.lat, s.lon))
                })
                .or_else(|| {
                    EXTRA_HUB_CITIES
                        .iter()
                        .find(|c| c.0 == code)
                        .map(|c| (c.3, c.4))
                })
                .map(|(a, b)| (Some(a), Some(b)))
                .unwrap_or((st_opt.map(|s| s.lat), st_opt.map(|s| s.lon)));

            upsert_catalog_entry_db(
                tx,
                code,
                name,
                uf,
                state_name,
                region_name,
                clat,
                clon,
                &now,
            )?;

            let uf_low = uf.to_lowercase();
            let slug = slugify(name);
            let tid = format!("br-{uf_low}-{slug}");
            let state_tid = format!("br-{uf_low}");
            let geo_ref = format!("data/static/states/br-{uf_low}.geojson#{code}");
            let meta_json = json!({
                "uf": uf,
                "state_name": state_name,
                "region": region_name,
            })
            .to_string();

            tx.execute(
                upsert_mun_sql,
                &[
                    SqlParam::from(tid.as_str()),
                    SqlParam::from(state_tid.as_str()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(code.as_str()),
                    SqlParam::from(geo_ref.as_str()),
                    clat.map(SqlParam::Float).unwrap_or(SqlParam::Null),
                    clon.map(SqlParam::Float).unwrap_or(SqlParam::Null),
                    SqlParam::from(meta_json.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            mun_terr_inserted += 1;

            let src = "IBGE Censo Demográfico 2022 (API Oficial)";
            let url = format!("https://cidades.ibge.gov.br/brasil/{uf_low}/{slug}");

            if let Some(&pop) = pop_by_ibge.get(code)
                && pop > 0.0
            {
                tx.execute(
                    insert_ind_sql,
                    &[
                        SqlParam::from(tid.as_str()),
                        SqlParam::from("populacao_total"),
                        SqlParam::Int(crate::common::scale_metric_x10000(pop)),
                        SqlParam::from("hab"),
                        SqlParam::Int(2022),
                        SqlParam::from(src),
                        SqlParam::from(url.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
            }
            if let Some(&dom) = dom_by_ibge.get(code)
                && dom > 0.0
            {
                tx.execute(
                    insert_ind_sql,
                    &[
                        SqlParam::from(tid.as_str()),
                        SqlParam::from("domicilios_ocupados"),
                        SqlParam::Int(crate::common::scale_metric_x10000(dom)),
                        SqlParam::from("domicilios"),
                        SqlParam::Int(2022),
                        SqlParam::from(src),
                        SqlParam::from(url.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
            }
            if let Some(&san) = san_by_ibge.get(code)
                && san >= 0.0
            {
                tx.execute(
                    insert_ind_sql,
                    &[
                        SqlParam::from(tid.as_str()),
                        SqlParam::from("saneamento_adequado_pct"),
                        SqlParam::Int(crate::common::scale_metric_x10000(san)),
                        SqlParam::from("%"),
                        SqlParam::Int(2022),
                        SqlParam::from(src),
                        SqlParam::from(url.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
            }
            if let Some(&lit) = lit_by_ibge.get(code)
                && lit > 0.0
            {
                tx.execute(
                    insert_ind_sql,
                    &[
                        SqlParam::from(tid.as_str()),
                        SqlParam::from("taxa_alfabetizacao_pct"),
                        SqlParam::Int(crate::common::scale_metric_x10000(lit)),
                        SqlParam::from("%"),
                        SqlParam::Int(2022),
                        SqlParam::from(src),
                        SqlParam::from(url.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
            }
        }
        Ok(())
    })?;

    // 2.5. Fase 2/3 Nacional: 17.576 Bairros Oficiais IBGE + 81 Senadores Reais + Canais Federais Validados
    let bairros_rep = crate::connectors::ibge::ingest_ibge_official_bairros_db(db, online).await?;
    let senado_rep = crate::connectors::senado::ingest_senado_mandates_db(db, online).await?;
    let _ = crate::connectors::channels::seed_verified_federal_channels_db(db)?;
    let _outcomes_recife = crate::connectors::outcomes::sync_outcomes_batch_db(db, online, true).await?;

    // 3. Pré-ativa em modo Zero Dado Sintético (IBGE 9514 + SICONFI LOA + CNES público filtrado +
    //    TransfereGov Emendas reais + PNCP + proveniência dos 6 eixos) todas as 27 capitais + 17 cidades-polo!
    let mut capitals_activated = 0_usize;
    for st in BRAZIL_STATES {
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(String::from(st.capital_ibge)),
                name: Some(String::from(st.capital)),
                uf: Some(String::from(st.uf)),
                online,
            },
        )
        .await;
        if res.is_ok() {
            capitals_activated += 1;
        }
    }

    let mut hubs_enriched = 0_usize;
    for &(code, name, uf, _, _, _) in EXTRA_HUB_CITIES {
        let res = activate_municipality_db(
            db,
            static_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(String::from(code)),
                name: Some(String::from(name)),
                uf: Some(String::from(uf)),
                online,
            },
        )
        .await;
        if res.is_ok() {
            hubs_enriched += 1;
        }
    }

    // 3.5. Ativa por padrão todos os municípios >= 100 mil habitantes usando Censo 2022 +
    //      malhas estaduais locais (online=false neste lote para provisionamento imediato sem
    //      rajada HTTP de 275x6 chamadas; enriquecimento externo roda sob demanda/scheduler).
    let pop_batch = activate_municipalities_above_population_db(
        db,
        static_dir,
        DEFAULT_MIN_ACTIVATION_POPULATION,
        false,
    )
    .await?;

    // 4. Evento nacional no audit_ledger + Checkpoint Merkle assinado com PQC híbrido
    let catalog_cnt = count_municipalities_catalog_db(db)? as usize;
    let keypair = HybridKeypair::from_seed_material(signing_seed)?;
    let event_payload = json!({
        "zero_synthetic_policy": true,
        "states_count": BRAZIL_STATES.len(),
        "municipalities_catalog_count": catalog_cnt,
        "municipalities_territories_count": mun_terr_inserted,
        "municipalities_with_censo2022_pop": pop_by_ibge.len(),
        "municipalities_with_censo2022_households": dom_by_ibge.len(),
        "municipalities_with_censo2022_sanitation": san_by_ibge.len(),
        "municipalities_with_censo2022_literacy": lit_by_ibge.len(),
        "municipalities_with_ibge_centroids": centroid_by_ibge.len(),
        "ibge_divisions_municipalities": ibge_divisions.by_mun.len(),
        "ibge_official_bairros_count": bairros_rep.bairros_inserted,
        "senators_ingested_count": senado_rep.senators_ingested,
        "state_geojson_files_count": state_geo_files,
        "pre_activated_capitals_count": capitals_activated,
        "enriched_hub_cities_count": hubs_enriched,
        "activated_above_100k_count": pop_batch.total_matching.saturating_sub(pop_batch.failed),
    });
    let cp = db.in_transaction(|tx| {
        append_event_tx(
            tx,
            "national_brazil_etl_loaded",
            "br",
            &event_payload,
            Some(&now),
        )?;
        create_signed_checkpoint_tx(
            tx,
            Some("etl-brasil-nacional-zero-sintetico-v1"),
            Some(&keypair),
            Some(&now),
        )
    })?;

    let _ = capiba_store::notifications_repo::sync_notifications_from_data_db(db, None);
    let ver = verify_chain_db(db)?;

    let lakehouse_report = crate::lakehouse_sync::sync_lakehouse_from_db(db, static_dir, None).await?;

    Ok(NationalEtlReport {
        db_path: String::from(db_label),
        static_dir: static_dir.display().to_string(),
        zero_synthetic_policy: true,
        states_count: BRAZIL_STATES.len(),
        municipalities_catalog_count: catalog_cnt,
        municipalities_territories_count: mun_terr_inserted,
        municipalities_with_censo2022_pop: pop_by_ibge.len(),
        municipalities_with_censo2022_households: dom_by_ibge.len(),
        municipalities_with_censo2022_sanitation: san_by_ibge.len(),
        municipalities_with_censo2022_literacy: lit_by_ibge.len(),
        municipalities_with_ibge_centroids: centroid_by_ibge.len(),
        ibge_divisions_municipalities: ibge_divisions.by_mun.len(),
        ibge_official_bairros_count: bairros_rep.bairros_inserted,
        senators_ingested_count: senado_rep.senators_ingested,
        state_geojson_files_count: state_geo_files,
        pre_activated_capitals_count: capitals_activated,
        enriched_hub_cities_count: hubs_enriched,
        activated_above_100k_count: pop_batch.total_matching.saturating_sub(pop_batch.failed),
        ledger_valid: ver.valid,
        ledger_entries: ver.checked_entries,
        checkpoint_signature_scheme: cp.signature_scheme,
        lakehouse_sync: Some(lakehouse_report),
    })
}
