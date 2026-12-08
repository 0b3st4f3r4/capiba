//! Static 27-state definitions, hub-city fallback catalog, and IBGE national municipality catalog sync.

#[cfg(feature = "sqlite")]
use std::path::Path;

#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{count_municipalities_catalog_db, upsert_catalog_entry_db};
use serde_json::Value;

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

/// Additional regional hub cities embedded for instant offline search and activation.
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

/// Seeds the minimal offline catalog (27 capitals + hub cities) for instant offline search.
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

/// SQLite-compatible wrapper for `seed_fallback_municipalities_catalog_db`.
#[cfg(feature = "sqlite")]
pub fn seed_fallback_municipalities_catalog(conn: &Connection) -> StoreResult<usize> {
    seed_fallback_municipalities_catalog_db(&SqliteConnRef(conn))
}

/// Synchronizes the **5,570 Brazilian municipalities** directly from IBGE's official Localidades API.
#[cfg(feature = "sqlite")]
pub async fn sync_ibge_national_catalog(db_path: &Path, online: bool) -> StoreResult<usize> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_national_catalog_db(&db, online).await
}

/// Backend-agnostic (`&CivicSqlDb`: SQLite or Postgres) version of `sync_ibge_national_catalog`.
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
