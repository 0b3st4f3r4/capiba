#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use capiba_etl::connectors::amendments::sync_transferegov_emendas_batch_db;
use capiba_etl::connectors::ana_snisb::sync_ana_snisb_db;
use capiba_etl::connectors::anatel::sync_anatel_db;
use capiba_etl::connectors::aneel_decfec::sync_aneel_decfec_db;
use capiba_etl::connectors::capag::sync_capag_db;
use capiba_etl::connectors::cauc::sync_cauc_db;
use capiba_etl::connectors::cgu_amendments::sync_cgu_emendas_db;
use capiba_etl::connectors::cgu_sanctions::sync_cgu_sancoes_db;
use capiba_etl::connectors::channels::seed_verified_federal_channels_db;
use capiba_etl::connectors::ckan_federated::sync_ckan_catalog_db;
use capiba_etl::connectors::cnes::{sync_cnes_batch_db, sync_cnes_bulk_db};
use capiba_etl::connectors::procurement_pgfn_tcu::{
    sync_compras_gov_14133_db, sync_pgfn_divida_ativa_db, sync_tcu_certidoes_db,
    sync_transferegov_extra_db,
};
use capiba_etl::connectors::contract_links::sync_contract_facility_links_db;
use capiba_etl::connectors::ombudsman_transparency::{
    sync_falabr_lai_db, sync_falabr_ouvidorias_db, sync_querido_diario_db,
    sync_querido_diario_gazettes_db,
};
use capiba_etl::connectors::facility_geo::sync_facility_geo_db;
use capiba_etl::connectors::hero_bank::sync_capitals_hero_bank;
use capiba_etl::connectors::ibge::{
    ingest_ibge_official_bairros_db, sync_ibge_censo2022_ages_batch_db,
};
use capiba_etl::connectors::ibge_biomes::sync_ibge_biomas_db;
use capiba_etl::connectors::ibge_extras::sync_ibge_censo_extras_db;
use capiba_etl::connectors::ibge_neighborhood_geometries::{
    sync_ibge_bairros_geojson_db, sync_ibge_multilayer_rural_batch_db,
};
use capiba_etl::connectors::ibge_munic_sinisa_s2id::{
    sync_atlas_s2id_db, sync_ibge_munic_db, sync_isp_rj_db, sync_salic_db, sync_sinisa_2023_db,
};
use capiba_etl::connectors::ibge_regic_risk_consortia::sync_ibge_regic_risk_consortia_db;
use capiba_etl::connectors::ibge_sidra_housing_agro::sync_ibge_sidra_7b_db;
use capiba_etl::connectors::inep::{import_inep_schools_csv_db, sync_inep_schools_db};
use capiba_etl::connectors::inep_education_indicators::sync_inep_indicadores_db;
use capiba_etl::connectors::inep_teacher_management::sync_inep_teacher_management_db;
use capiba_etl::connectors::infodengue::sync_infodengue_db;
use capiba_etl::connectors::ipca::sync_ipca_db;
use capiba_etl::connectors::ipea_inpe::sync_ipea_inpe_db;
use capiba_etl::connectors::cultural_maps::{
    import_mapas_culturais_json_db, sync_mapas_culturais_db,
};
use capiba_etl::connectors::mte_forced_labor_registry::sync_mte_lista_suja_db;
use capiba_etl::connectors::oscs::sync_oscs_ipea_db;
use capiba_etl::connectors::outcomes::sync_outcomes_batch_db;
use capiba_etl::connectors::pncp::sync_pncp_and_qsa_with_limit_db;
use capiba_etl::connectors::qsa::{sync_qsa_for_contractors_db, sync_rfb_qsa_bulk_db};
use capiba_etl::connectors::civil_registry::sync_registro_civil_db;
use capiba_etl::connectors::sadipem_pvl::sync_sadipem_pvl_db;
use capiba_etl::connectors::federal_senate::ingest_senado_mandates_db;
use capiba_etl::connectors::siconfi::{
    sync_siconfi_batch_with_options_db, sync_siconfi_rreo_batch_with_options_db,
    sync_tesouro_transferencias_db,
};
use capiba_etl::connectors::sipia::sync_sipia_cts_db;
use capiba_etl::connectors::srag_datasus::sync_srag_datasus_db;
use capiba_etl::connectors::suas::sync_suas_mds_db;
use capiba_etl::connectors::state_audit_courts::{
    sync_tce_ce_db, sync_tce_pe_db, sync_tce_rs_db, sync_tce_sp_db, sync_tcm_ba_db,
};
use capiba_etl::connectors::tse::{
    TseDumpSyncInput, import_tse_accounts_db, import_tse_candidates_csv_db, sync_tse_cycles_db,
    sync_tse_dump_db,
};
use capiba_etl::corpus_bundle::{apply_corpus_bundle_db, export_corpus_bundle_db};
use capiba_etl::lakehouse_sync::sync_lakehouse_from_db;
use capiba_etl::maintenance::{
    dedupe_indicators_db, migrate_identity_db, purge_synthetic_db, re_enrich_offline_db,
};
use capiba_etl::national::orchestrator::{
    ActivateMunicipalityInput, DEFAULT_MIN_ACTIVATION_POPULATION,
    activate_municipalities_above_population_db, activate_municipality_db, run_national_brazil_etl,
    run_national_brazil_etl_db, sync_ibge_national_catalog_db,
};
use capiba_etl::EtlOptions;
use capiba_store::sql_db::CivicSqlDb;

fn resolve_postgres_url(explicit_url: Option<&str>) -> Result<Option<String>, String> {
    if let Some(u) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(u.to_owned()));
    }
    let backend = capiba_store::env_file::get_env_var("CAPIBA_OLTP_BACKEND")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let env_pg = capiba_store::env_file::get_env_var("CAPIBA_POSTGRES_URL")
        .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_DATABASE_URL"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if backend == "postgres" || backend == "postgresql" {
        return env_pg.map(Some).ok_or_else(|| {
            String::from(
                "CAPIBA_OLTP_BACKEND=postgres exige --postgres-url, CAPIBA_POSTGRES_URL ou CAPIBA_DATABASE_URL definida.",
            )
        });
    }
    Ok(capiba_store::env_file::get_env_var("CAPIBA_POSTGRES_URL")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

fn open_cli_db(postgres_url: Option<&str>, db_path: &Path) -> Result<(CivicSqlDb, String), String> {
    if let Some(pg_url) = resolve_postgres_url(postgres_url)? {
        #[cfg(feature = "postgres")]
        {
            let db = CivicSqlDb::connect_postgres(&pg_url).map_err(|e| e.to_string())?;
            return Ok((db, String::from("postgres")));
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = pg_url;
            return Err(String::from(
                "Backend PostgreSQL solicitado, mas este binário capiba-etl foi compilado sem `--features postgres`.",
            ));
        }
    }
    let db = CivicSqlDb::open_sqlite(db_path).map_err(|e| e.to_string())?;
    Ok((db, db_path.display().to_string()))
}

fn open_identity_cli_db(
    identity_postgres_url: Option<&str>,
    identity_db_path: Option<&Path>,
) -> Result<(CivicSqlDb, String), String> {
    let env_id_pg = capiba_store::env_file::get_env_var("CAPIBA_IDENTITY_POSTGRES_URL")
        .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_IDENTITY_DATABASE_URL"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let pg_opt = identity_postgres_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(env_id_pg);
    if let Some(pg_url) = pg_opt {
        #[cfg(feature = "postgres")]
        {
            let db = CivicSqlDb::connect_postgres(&pg_url).map_err(|e| e.to_string())?;
            return Ok((db, String::from("postgres_identity")));
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = pg_url;
            return Err(String::from(
                "Backend PostgreSQL de identidade solicitado, mas `capiba-etl` foi compilado sem `--features postgres`.",
            ));
        }
    }
    let Some(id_path) = identity_db_path else {
        return Err(String::from(
            "Informe --identity-db <identity_db> ou --identity-postgres-url <url>",
        ));
    };
    let id_conn = capiba_store::db::open_identity_connection(id_path).map_err(|e| e.to_string())?;
    let db = CivicSqlDb::from_sqlite_connection(id_conn);
    Ok((db, id_path.display().to_string()))
}

async fn handle_subcommand() -> Option<i32> {
    let mut raw_args = std::env::args().skip(1).peekable();
    let first = raw_args.peek()?.clone();
    if !matches!(
        first.as_str(),
        "purge-synthetic"
            | "migrate-identity"
            | "sync-tse-dump"
            | "re-enrich-offline"
            | "sync-hero-bank"
            | "dedupe-indicators"
    ) {
        return None;
    }
    let cmd = raw_args.next()?;

    match cmd.as_str() {
        "purge-synthetic" | "migrate-identity" => {
            let mut db_path: Option<PathBuf> = None;
            let mut postgres_url: Option<String> = None;
            let mut identity_db_path: Option<PathBuf> = None;
            let mut identity_postgres_url: Option<String> = None;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => {
                        db_path = raw_args.next().map(PathBuf::from);
                    }
                    "--postgres-url" => {
                        postgres_url = raw_args.next();
                    }
                    "--identity-db" => {
                        identity_db_path = raw_args.next().map(PathBuf::from);
                    }
                    "--identity-postgres-url" => {
                        identity_postgres_url = raw_args.next();
                    }
                    _ => {}
                }
            }

            let pg_resolved = resolve_postgres_url(postgres_url.as_deref());
            if pg_resolved.as_ref().ok().and_then(|o| o.as_ref()).is_none() && db_path.is_none() {
                eprintln!("Uso: capiba-etl {cmd} (--db <caminho_db> | --postgres-url <url>)");
                return Some(1);
            }
            let fallback_db = db_path.unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
            let (db, db_label) = match open_cli_db(postgres_url.as_deref(), &fallback_db) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("{err}");
                    return Some(1);
                }
            };

            if cmd == "purge-synthetic" {
                return match purge_synthetic_db(&db, &db_label) {
                    Ok(rep) => {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                        Some(0)
                    }
                    Err(err) => {
                        eprintln!("Erro ao executar purge-synthetic: {err}");
                        Some(1)
                    }
                };
            }

            let (id_db, id_label) = match open_identity_cli_db(
                identity_postgres_url.as_deref(),
                identity_db_path.as_deref(),
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("Uso: capiba-etl migrate-identity --db <public_db> --identity-db <identity_db> ({err})");
                    return Some(1);
                }
            };
            match migrate_identity_db(&db, &id_db, &db_label, &id_label) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    Some(0)
                }
                Err(err) => {
                    eprintln!("Erro ao executar migrate-identity: {err}");
                    Some(1)
                }
            }
        }
        "sync-tse-dump" => {
            let mut db_path: Option<PathBuf> = None;
            let mut postgres_url: Option<String> = None;
            let mut cand_zip: Option<PathBuf> = None;
            let mut votes_zip: Option<PathBuf> = None;
            let mut accounts_zip: Option<PathBuf> = None;
            let mut year: Option<i64> = None;
            let mut expected_cand_sha256: Option<String> = None;
            let mut expected_votes_sha256: Option<String> = None;
            let mut expected_accounts_sha256: Option<String> = None;
            let mut uf_filter: Option<String> = None;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
                    "--postgres-url" => postgres_url = raw_args.next(),
                    "--cand-zip" => cand_zip = raw_args.next().map(PathBuf::from),
                    "--votes-zip" => votes_zip = raw_args.next().map(PathBuf::from),
                    "--accounts-zip" => accounts_zip = raw_args.next().map(PathBuf::from),
                    "--year" => {
                        year = raw_args.next().and_then(|v| v.trim().parse::<i64>().ok());
                    }
                    "--expected-cand-sha256" => expected_cand_sha256 = raw_args.next(),
                    "--expected-votes-sha256" => expected_votes_sha256 = raw_args.next(),
                    "--expected-accounts-sha256" => expected_accounts_sha256 = raw_args.next(),
                    "--uf" => uf_filter = raw_args.next(),
                    _ => {}
                }
            }

            let pg_resolved = resolve_postgres_url(postgres_url.as_deref());
            let Some(yr) = year else {
                eprintln!(
                    "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] [--votes-zip <zip>] [--accounts-zip <zip>] --year <2020|2022|2024|2026> [--expected-cand-sha256 <hex>] [--expected-votes-sha256 <hex>] [--expected-accounts-sha256 <hex>]"
                );
                return Some(1);
            };
            if cand_zip.is_none() && accounts_zip.is_none() {
                eprintln!(
                    "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] [--accounts-zip <zip>] --year <2020|2022|2024|2026>"
                );
                return Some(1);
            }
            if pg_resolved.as_ref().ok().and_then(|o| o.as_ref()).is_none() && db_path.is_none() {
                eprintln!(
                    "Uso: capiba-etl sync-tse-dump (--db <path> | --postgres-url <url>) [--cand-zip <zip>] ..."
                );
                return Some(1);
            }
            let fallback_db = db_path.unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
            let (db, _) = match open_cli_db(postgres_url.as_deref(), &fallback_db) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("{err}");
                    return Some(1);
                }
            };

            let input = TseDumpSyncInput {
                cand_zip: cand_zip.as_deref(),
                votes_zip: votes_zip.as_deref(),
                accounts_zip: accounts_zip.as_deref(),
                year: yr,
                expected_cand_sha256: expected_cand_sha256.as_deref(),
                expected_votes_sha256: expected_votes_sha256.as_deref(),
                expected_accounts_sha256: expected_accounts_sha256.as_deref(),
                uf_filter: uf_filter.as_deref(),
            };
            match sync_tse_dump_db(&db, &input) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    Some(0)
                }
                Err(err) => {
                    eprintln!("Erro ao executar sync-tse-dump: {err}");
                    Some(1)
                }
            }
        }
        "re-enrich-offline" => {
            let mut db_path: Option<PathBuf> = None;
            let mut postgres_url: Option<String> = None;
            let mut static_dir: Option<PathBuf> = None;
            let mut limit: Option<usize> = None;
            let mut online = false;
            let mut dry_run = false;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
                    "--postgres-url" => postgres_url = raw_args.next(),
                    "--static-dir" => static_dir = raw_args.next().map(PathBuf::from),
                    "--limit" => {
                        limit = raw_args.next().and_then(|v| v.trim().parse::<usize>().ok());
                    }
                    "--online" => online = true,
                    "--dry-run" => dry_run = true,
                    _ => {}
                }
            }

            let pg_resolved = resolve_postgres_url(postgres_url.as_deref());
            if pg_resolved.as_ref().ok().and_then(|o| o.as_ref()).is_none() && db_path.is_none() {
                eprintln!(
                    "Uso: capiba-etl re-enrich-offline (--db <path> | --postgres-url <url>) --static-dir <dir> [--limit <N>] [--online] [--dry-run]"
                );
                return Some(1);
            }
            let fallback_db = db_path.unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
            let (db, db_label) = match open_cli_db(postgres_url.as_deref(), &fallback_db) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("{err}");
                    return Some(1);
                }
            };
            let stat = static_dir.unwrap_or_else(|| EtlOptions::default().static_dir);

            match re_enrich_offline_db(&db, &db_label, &stat, limit, online, dry_run).await {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    Some(0)
                }
                Err(err) => {
                    eprintln!("Erro ao executar re-enrich-offline: {err}");
                    Some(1)
                }
            }
        }
        "dedupe-indicators" => {
            let mut db_path: Option<PathBuf> = None;
            let mut postgres_url: Option<String> = None;
            let mut dry_run = false;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
                    "--postgres-url" => postgres_url = raw_args.next(),
                    "--dry-run" => dry_run = true,
                    _ => {}
                }
            }

            let pg_resolved = resolve_postgres_url(postgres_url.as_deref());
            if pg_resolved.as_ref().ok().and_then(|o| o.as_ref()).is_none() && db_path.is_none() {
                eprintln!(
                    "Uso: capiba-etl dedupe-indicators (--db <path> | --postgres-url <url>) [--dry-run]"
                );
                return Some(1);
            }
            let fallback_db = db_path.unwrap_or_else(|| PathBuf::from("data/capiba_brasil.db"));
            let (db, db_label) = match open_cli_db(postgres_url.as_deref(), &fallback_db) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("{err}");
                    return Some(1);
                }
            };
            match dedupe_indicators_db(&db, &db_label, dry_run) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    Some(0)
                }
                Err(err) => {
                    eprintln!("Erro ao executar dedupe-indicators: {err}");
                    Some(1)
                }
            }
        }
        "sync-hero-bank" => {
            let mut output_dir = PathBuf::from("web/assets/hero");
            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--output" | "--out-dir" => {
                        if let Some(v) = raw_args.next() {
                            output_dir = PathBuf::from(v);
                        }
                    }
                    "--capitals" => {}
                    _ => {}
                }
            }
            match sync_capitals_hero_bank(&output_dir).await {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    Some(0)
                }
                Err(err) => {
                    eprintln!("Erro ao sincronizar banco curado hero: {err}");
                    Some(1)
                }
            }
        }
        _ => None,
    }
}

#[tokio::main]
async fn main() {
    if let Some(code) = handle_subcommand().await {
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }

    let mut opts = EtlOptions::default();
    let mut explicit_db_path = capiba_store::env_file::get_env_var("CAPIBA_DB_PATH").is_some();
    let mut postgres_url: Option<String> = None;
    let mut ibge_code: Option<String> = None;
    let mut city_name: Option<String> = None;
    let mut city_uf: Option<String> = None;
    let mut sync_catalog = false;
    let mut activate_above_pop: Option<f64> = None;
    let mut sync_bairros = false;
    let mut sync_bairros_geojson = false;
    let mut sync_setores_rurais = false;
    let mut sync_mapas_culturais_flag = false;
    let mut import_mapas_culturais_path: Option<PathBuf> = None;
    let mut batch_limit: Option<usize> = None;
    let mut sync_senado = false;
    let mut sync_qsa = false;
    let mut sync_qsa_bulk = false;
    let mut sync_outcomes = false;
    let mut sync_outcomes_all = false;
    let mut sync_pncp = false;
    let mut sync_tse = false;
    let mut sync_suas = false;
    let mut sync_oscs = false;
    let mut sync_inep = false;
    let mut sync_sipia = false;
    let mut sync_ibge_9514 = false;
    let mut sync_siconfi = false;
    let mut sync_siconfi_rreo = false;
    let mut sync_tesouro_transferencias = false;
    let mut sync_cnes = false;
    let mut sync_cnes_bulk = false;
    let mut sync_amendments = false;
    let mut sync_cgu_sancoes = false;
    let mut sync_capag = false;
    let mut sync_ibge_extras = false;
    let mut sync_cgu_emendas = false;
    let mut sync_ipea = false;
    let mut sync_inpe = false;
    let mut sync_registro_civil = false;
    let mut sync_facility_geo = false;
    let mut download_missing = false;
    let mut sync_tce_pe = false;
    let mut sync_tce_sp = false;
    let mut sync_tce_rs = false;
    let mut sync_tce_ce = false;
    let mut sync_tcm_ba = false;
    let mut sync_compras_gov = false;
    let mut sync_pgfn_divida = false;
    let mut sync_tcu_certidoes = false;
    let mut sync_transferegov_extra = false;
    let mut all_municipalities = false;
    let mut sync_anatel = false;
    let mut anatel_fixa_only = false;
    let mut sync_falabr_ouvidorias = false;
    let mut sync_falabr_lai = false;
    let mut sync_querido_diario = false;
    let mut sync_qd_gazettes = false;
    let mut sync_ibge_munic = false;
    let mut sync_atlas_s2id = false;
    let mut sync_sinisa = false;
    let mut sync_salic = false;
    let mut sync_isp_rj = false;
    let mut sync_ckan_catalog = false;
    let mut sync_ipca = false;
    let mut sync_biomas = false;
    let mut sync_infodengue = false;
    let mut sync_cauc = false;
    let mut sync_snisb = false;
    let mut sync_aneel_decfec = false;
    let mut sync_mte_lista_suja = false;
    let mut sync_inep_indicadores = false;
    let mut sync_srag = false;
    let mut sync_sadipem_pvl = false;
    let mut sync_ibge_sidra_7b = false;
    let mut sync_inep_teacher_management = false;
    let mut sync_ibge_regic_risk_consortia = false;
    let mut link_contract_facilities = false;
    let mut tse_years: Vec<i64> = Vec::new();
    let mut import_tse_cand: Option<PathBuf> = None;
    let mut import_tse_accounts: Option<PathBuf> = None;
    let mut import_inep: Option<PathBuf> = None;
    let mut export_corpus_dir: Option<PathBuf> = None;
    let mut apply_corpus_dir: Option<PathBuf> = None;
    let mut trusted_signer_pk_json: Option<PathBuf> = None;
    let mut allow_unsigned_dev_bundle = false;
    let mut signing_seed_arg: Option<String> = None;
    let mut sync_lakehouse_flag = false;
    let mut lakehouse_dir_arg: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--offline" => opts.online = false,
            "--online" => opts.online = true,
            "--sync-catalog" => sync_catalog = true,
            "--brasil" | "--brazil" | "--nacional" => {}
            "--activate-above-pop" => {
                let next_num = args
                    .peek()
                    .and_then(|v| v.parse::<f64>().ok());
                if let Some(n) = next_num {
                    let _ = args.next();
                    activate_above_pop = Some(n);
                } else {
                    activate_above_pop = Some(DEFAULT_MIN_ACTIVATION_POPULATION);
                }
            }
            "--sync-bairros" => sync_bairros = true,
            "--sync-bairros-geojson" => sync_bairros_geojson = true,
            "--sync-setores-rurais" => sync_setores_rurais = true,
            "--sync-mapas-culturais" => sync_mapas_culturais_flag = true,
            "--import-mapas-culturais" => {
                import_mapas_culturais_path = args.next().map(PathBuf::from);
            }
            "--limit" => {
                batch_limit = args.next().and_then(|v| v.trim().parse::<usize>().ok());
            }
            "--sync-senado" => sync_senado = true,
            "--sync-qsa" => sync_qsa = true,
            "--sync-qsa-bulk" => sync_qsa_bulk = true,
            "--sync-outcomes" => sync_outcomes = true,
            "--sync-outcomes-all" => sync_outcomes_all = true,
            "--sync-pncp" => sync_pncp = true,
            "--sync-tse" => sync_tse = true,
            "--sync-suas" => sync_suas = true,
            "--sync-oscs" => sync_oscs = true,
            "--sync-inep" => sync_inep = true,
            "--sync-sipia" => sync_sipia = true,
            "--sync-ibge-9514" => sync_ibge_9514 = true,
            "--sync-siconfi" => sync_siconfi = true,
            "--sync-siconfi-rreo" => sync_siconfi_rreo = true,
            "--sync-tesouro-transferencias" => sync_tesouro_transferencias = true,
            "--sync-cnes" => sync_cnes = true,
            "--sync-cnes-bulk" => sync_cnes_bulk = true,
            "--sync-amendments" => sync_amendments = true,
            "--sync-cgu-sancoes" => sync_cgu_sancoes = true,
            "--sync-capag" => sync_capag = true,
            "--sync-ibge-extras" => sync_ibge_extras = true,
            "--sync-cgu-emendas" => sync_cgu_emendas = true,
            "--sync-ipea" => sync_ipea = true,
            "--sync-inpe" => sync_inpe = true,
            "--sync-ipea-inpe" => {
                sync_ipea = true;
                sync_inpe = true;
            }
            "--sync-registro-civil" => sync_registro_civil = true,
            "--sync-facility-geo" => sync_facility_geo = true,
            "--download-missing" => download_missing = true,
            "--sync-tce-pe" => sync_tce_pe = true,
            "--sync-tce-sp" => sync_tce_sp = true,
            "--sync-tce-rs" => sync_tce_rs = true,
            "--sync-tce-ce" => sync_tce_ce = true,
            "--sync-tcm-ba" => sync_tcm_ba = true,
            "--sync-compras-gov" => sync_compras_gov = true,
            "--sync-pgfn-divida" => sync_pgfn_divida = true,
            "--sync-tcu-certidoes" => sync_tcu_certidoes = true,
            "--sync-transferegov-extra" => sync_transferegov_extra = true,
            "--all-municipalities" => all_municipalities = true,
            "--sync-anatel" => sync_anatel = true,
            "--anatel-fixa-only" => anatel_fixa_only = true,
            "--sync-falabr-ouvidorias" => sync_falabr_ouvidorias = true,
            "--sync-falabr-lai" => sync_falabr_lai = true,
            "--sync-querido-diario" => sync_querido_diario = true,
            "--sync-qd-gazettes" => sync_qd_gazettes = true,
            "--sync-ibge-munic" => sync_ibge_munic = true,
            "--sync-atlas-s2id" => sync_atlas_s2id = true,
            "--sync-sinisa" => sync_sinisa = true,
            "--sync-salic" => sync_salic = true,
            "--sync-isp-rj" => sync_isp_rj = true,
            "--sync-ckan-catalog" => sync_ckan_catalog = true,
            "--sync-ipca" => sync_ipca = true,
            "--sync-biomas" => sync_biomas = true,
            "--sync-infodengue" => sync_infodengue = true,
            "--sync-cauc" => sync_cauc = true,
            "--sync-snisb" => sync_snisb = true,
            "--sync-aneel-decfec" => sync_aneel_decfec = true,
            "--sync-mte-lista-suja" => sync_mte_lista_suja = true,
            "--sync-inep-indicadores" => sync_inep_indicadores = true,
            "--sync-srag" => sync_srag = true,
            "--sync-sadipem-pvl" => sync_sadipem_pvl = true,
            "--sync-ibge-sidra-7b" => sync_ibge_sidra_7b = true,
            "--sync-inep-teacher-management" => sync_inep_teacher_management = true,
            "--sync-ibge-regic-risk-consortia" => sync_ibge_regic_risk_consortia = true,
            "--link-contract-facilities" => link_contract_facilities = true,
            "--sync-lakehouse" => sync_lakehouse_flag = true,
            "--lakehouse-dir" => lakehouse_dir_arg = args.next().map(PathBuf::from),
            "--years" => {
                if let Some(v) = args.next() {
                    tse_years = v
                        .split(',')
                        .filter_map(|s| s.trim().parse::<i64>().ok())
                        .collect();
                }
            }
            "--import-tse-cand" => import_tse_cand = args.next().map(PathBuf::from),
            "--import-tse-accounts" => import_tse_accounts = args.next().map(PathBuf::from),
            "--import-inep" => import_inep = args.next().map(PathBuf::from),
            "--export-corpus-bundle" => export_corpus_dir = args.next().map(PathBuf::from),
            "--apply-corpus-bundle" => apply_corpus_dir = args.next().map(PathBuf::from),
            "--trusted-signer-pk-json" => {
                trusted_signer_pk_json = args.next().map(PathBuf::from);
            }
            "--allow-unsigned-dev-bundle" => allow_unsigned_dev_bundle = true,
            "--signing-seed" => signing_seed_arg = args.next(),
            "--postgres-url" => {
                postgres_url = args.next();
            }
            "--db-path" => {
                if let Some(v) = args.next() {
                    opts.db_path = PathBuf::from(v);
                    explicit_db_path = true;
                }
            }
            "--static-dir" => {
                if let Some(v) = args.next() {
                    opts.static_dir = PathBuf::from(v);
                }
            }
            "--ibge" => ibge_code = args.next(),
            "--city" => city_name = args.next(),
            "--uf" => city_uf = args.next(),
            _ => {}
        }
    }

    if !explicit_db_path && PathBuf::from("data/capiba_brasil.db").exists() {
        opts.db_path = PathBuf::from("data/capiba_brasil.db");
    }

    let resolved_pg = match resolve_postgres_url(postgres_url.as_deref()) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    let is_postgres = resolved_pg.is_some();

    let (db, db_label) = match open_cli_db(resolved_pg.as_deref(), &opts.db_path) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Erro ao conectar banco ETL: {err}");
            std::process::exit(1);
        }
    };

    if sync_lakehouse_flag {
        match sync_lakehouse_from_db(&db, &opts.static_dir, lakehouse_dir_arg.as_deref()).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Lakehouse: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(out_dir) = export_corpus_dir {
        let seed = signing_seed_arg
            .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_CORPUS_SIGNING_SEED"))
            .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_SIGNING_SEED"));
        match export_corpus_bundle_db(&db, &opts.static_dir, &out_dir, seed.as_deref()) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao exportar pacote corpus: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(in_dir) = apply_corpus_dir {
        let env_signers_json =
            capiba_store::env_file::get_env_var("CAPIBA_TRUSTED_BUNDLE_SIGNERS_JSON");
        let env_signers_file =
            capiba_store::env_file::get_env_var("CAPIBA_TRUSTED_BUNDLE_SIGNERS_FILE")
                .map(PathBuf::from);
        let pk_file = trusted_signer_pk_json.as_deref().or(env_signers_file.as_deref());
        let trusted_pks = match resolve_trusted_bundle_signers(
            pk_file,
            env_signers_json.as_deref(),
            allow_unsigned_dev_bundle,
        ) {
            Ok(pks) => pks,
            Err(err) => {
                eprintln!("Custódia PQC falhou-fechado em --apply-corpus-bundle: {err}");
                std::process::exit(1);
            }
        };
        if trusted_pks.is_empty() {
            eprintln!(
                "AVISO [dev]: --allow-unsigned-dev-bundle ativo; aplicando corpus sem lista de assinantes PQC confiáveis."
            );
        }
        let staging_dir = in_dir.join(".staging");
        match apply_corpus_bundle_db(
            &db,
            &db_label,
            &staging_dir,
            &opts.static_dir,
            &in_dir,
            &trusted_pks,
        ) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao aplicar pacote corpus: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(min_pop) = activate_above_pop {
        match activate_municipalities_above_population_db(
            &db,
            &opts.static_dir,
            min_pop,
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao ativar municípios acima de {min_pop} habitantes: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_suas {
        match sync_suas_mds_db(
            &db,
            std::path::Path::new("data/raw"),
            city_uf.as_deref(),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SAGI/MDS CadSUAS: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_oscs {
        match sync_oscs_ipea_db(
            &db,
            std::path::Path::new("data/raw"),
            city_uf.as_deref(),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Mapa das OSCs (IPEA): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_inep {
        match sync_inep_schools_db(
            &db,
            std::path::Path::new("data/raw"),
            city_uf.as_deref(),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar INEP Censo Escolar: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_sipia {
        match sync_sipia_cts_db(
            &db,
            std::path::Path::new("data/raw"),
            city_uf.as_deref(),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SIPIA / Conselhos Tutelares: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ibge_9514 {
        match sync_ibge_censo2022_ages_batch_db(&db, opts.online, false).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE Censo 2022 (Tabela 9514): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_siconfi_rreo {
        match sync_siconfi_rreo_batch_with_options_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
            batch_limit,
            &tse_years,
            all_municipalities,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SICONFI RREO/RGF/Transferências: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tesouro_transferencias {
        match sync_tesouro_transferencias_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
            &tse_years,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Tesouro CKAN Transferências: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_siconfi {
        match sync_siconfi_batch_with_options_db(
            &db,
            opts.online,
            city_uf.as_deref(),
            batch_limit,
            all_municipalities,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SICONFI LOA: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_cnes_bulk {
        match sync_cnes_bulk_db(&db, std::path::Path::new("data/raw"), city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar CNES Bulk FTP/DataSUS: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_cnes {
        match sync_cnes_batch_db(&db, opts.online, city_uf.as_deref(), batch_limit).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar CNES/DataSUS: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_amendments {
        match sync_transferegov_emendas_batch_db(&db, opts.online, city_uf.as_deref()).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Emendas TransfereGov: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_cgu_sancoes {
        match sync_cgu_sancoes_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar CGU Sanções (CEIS/CNEP/CEPIM): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_capag {
        match sync_capag_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Tesouro CAPAG 2026: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ibge_extras {
        match sync_ibge_censo_extras_db(&db, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE Censo 2022 Extras: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_cgu_emendas {
        match sync_cgu_emendas_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar CGU Emendas Parlamentares: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_registro_civil {
        match sync_registro_civil_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
            &tse_years,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE Registro Civil (2609/2684): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_facility_geo {
        match sync_facility_geo_db(
            &db,
            &opts.static_dir,
            std::path::Path::new("data/raw"),
            opts.online,
            download_missing,
            city_uf.as_deref(),
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao reatribuir equipamentos via Point-in-Polygon: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tce_pe {
        let yr = tse_years.first().copied().unwrap_or(2024);
        match sync_tce_pe_db(&db, opts.online, batch_limit, yr).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCE-PE Contratos: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tce_sp {
        let yr = tse_years.first().copied().unwrap_or(2024);
        match sync_tce_sp_db(&db, opts.online, batch_limit, yr).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCE-SP Despesas: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tce_rs {
        match sync_tce_rs_db(&db, std::path::Path::new("data/raw"), opts.online, &tse_years).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCE-RS LicitaCon: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tce_ce {
        let yr = tse_years.first().copied().unwrap_or(2024);
        match sync_tce_ce_db(&db, opts.online, batch_limit, yr).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCE-CE SIM: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tcm_ba {
        let yr = tse_years.first().copied().unwrap_or(2024);
        match sync_tcm_ba_db(&db, opts.online, batch_limit, yr).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCM-BA: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_compras_gov {
        let yr = tse_years.first().copied().unwrap_or(2025);
        match sync_compras_gov_14133_db(&db, opts.online, city_uf.as_deref(), batch_limit, yr).await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Compras.gov.br 14.133: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_pgfn_divida {
        match sync_pgfn_divida_ativa_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar PGFN Dívida Ativa (SIDA): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tcu_certidoes {
        match sync_tcu_certidoes_db(&db, opts.online, batch_limit).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TCU Certidões Consolidadas: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_transferegov_extra {
        match sync_transferegov_extra_db(&db, opts.online, batch_limit).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar TransfereGov Fundo-a-Fundo & TED: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_anatel {
        match sync_anatel_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            anatel_fixa_only,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar ANATEL Conectividade: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_falabr_ouvidorias {
        match sync_falabr_ouvidorias_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
            &tse_years,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Fala.BR e-Ouvidorias: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_falabr_lai {
        match sync_falabr_lai_db(&db, city_uf.as_deref(), &tse_years, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Fala.BR e-SIC / LAI: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_querido_diario {
        match sync_querido_diario_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Querido Diário: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_qd_gazettes {
        let lakehouse_dir = lakehouse_dir_arg
            .as_deref()
            .unwrap_or_else(|| Path::new("data/lakehouse"));
        let limit = batch_limit.unwrap_or(30);
        match sync_querido_diario_gazettes_db(
            &db,
            lakehouse_dir,
            city_uf.as_deref(),
            limit,
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Querido Diário Gazettes: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ibge_munic {
        match sync_ibge_munic_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE MUNIC 2023/2024: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_atlas_s2id {
        match sync_atlas_s2id_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Atlas Digital S2iD: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_sinisa {
        match sync_sinisa_2023_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SINISA 2023: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_salic {
        match sync_salic_db(
            &db,
            std::path::Path::new("data/raw"),
            opts.online,
            city_uf.as_deref(),
            batch_limit,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar SALIC API: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_isp_rj {
        match sync_isp_rj_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar ISP-RJ Segurança Pública: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ckan_catalog {
        match sync_ckan_catalog_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Catálogo Federado CKAN: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ipca {
        match sync_ipca_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar série IPCA oficial: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_biomas {
        match sync_ibge_biomas_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE Biomas Municipais 2024: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_infodengue {
        let current_year = i64::from(chrono::Datelike::year(&chrono::Utc::now()));
        let years_window = if tse_years.is_empty() {
            (current_year - 1, current_year)
        } else {
            let y0 = *tse_years.iter().min().unwrap_or(&(current_year - 1));
            let y1 = *tse_years.iter().max().unwrap_or(&current_year);
            (y0, y1)
        };
        let limit = batch_limit.unwrap_or(100);
        match sync_infodengue_db(&db, city_uf.as_deref(), limit, years_window, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar InfoDengue / Fiocruz: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_cauc {
        match sync_cauc_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar STN CAUC: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_snisb {
        match sync_ana_snisb_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar ANA SNISB: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_aneel_decfec {
        match sync_aneel_decfec_db(&db, city_uf.as_deref(), &tse_years, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar ANEEL DEC/FEC: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_mte_lista_suja {
        match sync_mte_lista_suja_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar MTE Lista Suja: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_inep_indicadores {
        match sync_inep_indicadores_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar INEP Indicadores Educacionais: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_srag {
        match sync_srag_datasus_db(&db, city_uf.as_deref(), &tse_years, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar OpenDataSUS SRAG: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_sadipem_pvl {
        match sync_sadipem_pvl_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar STN SADIPEM/PVL: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ibge_sidra_7b {
        match sync_ibge_sidra_7b_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IBGE SIDRA Fase 7B (9856/5457/6852): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_inep_teacher_management {
        match sync_inep_teacher_management_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Failed to sync INEP teacher/management indicators (AFD/ATU/ICG/IRD): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ibge_regic_risk_consortia {
        match sync_ibge_regic_risk_consortia_db(&db, city_uf.as_deref(), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Failed to sync IBGE MUNIC risk/consortia and REGIC 2018: {err}");
                std::process::exit(1);
            }
        }
    }

    if link_contract_facilities {
        match sync_contract_facility_links_db(&db) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao vincular contract_facilities / cnpj_root_8: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_ipea || sync_inpe {
        match sync_ipea_inpe_db(&db, std::path::Path::new("data/raw"), opts.online, sync_ipea, sync_inpe).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar IPEA Data / INPE BDQueimadas: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_pncp {
        match sync_pncp_and_qsa_with_limit_db(&db, opts.online, city_uf.as_deref(), 5, batch_limit).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar PNCP + QSA: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_tse {
        match sync_tse_cycles_db(
            &db,
            std::path::Path::new("data/raw/tse"),
            &tse_years,
            city_uf.as_deref(),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar ciclos TSE (2020/2022/2024/2026): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_outcomes || sync_outcomes_all {
        let _ = seed_verified_federal_channels_db(&db);
        match sync_outcomes_batch_db(&db, opts.online, !sync_outcomes_all).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar resultados IDEB/SIM/PIB: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(json_p) = import_mapas_culturais_path {
        match import_mapas_culturais_json_db(&db, &json_p, city_uf.as_deref()) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao importar JSON Mapas Culturais: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_mapas_culturais_flag {
        match sync_mapas_culturais_db(&db, city_uf.as_deref(), batch_limit, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar Mapas Culturais / MinC: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_setores_rurais {
        match sync_ibge_multilayer_rural_batch_db(
            &db,
            &opts.static_dir,
            std::path::Path::new("data/raw"),
            city_uf.as_deref(),
            batch_limit,
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar distritos e setores rurais/urbanos em lote: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_bairros_geojson {
        match sync_ibge_bairros_geojson_db(
            &db,
            &opts.static_dir,
            std::path::Path::new("data/raw"),
            opts.online,
        )
        .await
        {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar malhas GeoJSON de bairros IBGE: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_bairros {
        match ingest_ibge_official_bairros_db(&db, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao ingerir bairros oficiais IBGE: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_senado {
        match ingest_senado_mandates_db(&db, opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao ingerir Senado Federal: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_qsa_bulk {
        match sync_rfb_qsa_bulk_db(&db, std::path::Path::new("data/raw"), opts.online).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar RFB CNPJ/QSA Bulk: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_qsa {
        match sync_qsa_for_contractors_db(&db, opts.online, 50).await {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar QSA Receita Federal: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(csv) = import_tse_cand {
        match import_tse_candidates_csv_db(&db, &csv) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao importar CSV TSE: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(acc_path) = import_tse_accounts {
        match import_tse_accounts_db(&db, &acc_path, tse_years.first().copied(), city_uf.as_deref()) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao importar Prestação de Contas TSE: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(csv) = import_inep {
        match import_inep_schools_csv_db(&db, &csv) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(err) => {
                eprintln!("Erro ao importar CSV INEP: {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_catalog {
        match sync_ibge_national_catalog_db(&db, opts.online).await {
            Ok(total) => {
                println!("{{\"catalog_municipalities\": {total}}}");
                return;
            }
            Err(err) => {
                eprintln!("Erro ao sincronizar catálogo IBGE: {err}");
                std::process::exit(1);
            }
        }
    }

    if ibge_code.is_some() || city_name.is_some() {
        let input = ActivateMunicipalityInput {
            ibge_code,
            name: city_name,
            uf: city_uf,
            online: opts.online,
        };
        match activate_municipality_db(&db, &opts.static_dir, &input).await {
            Ok(rep) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| String::from("{}"))
                );
            }
            Err(err) => {
                eprintln!("Erro ao ativar município: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let etl_res = if is_postgres {
        run_national_brazil_etl_db(&db, &opts.static_dir, opts.online, &opts.signing_seed).await
    } else {
        if !explicit_db_path {
            opts.db_path = PathBuf::from("data/capiba_brasil.db");
        }
        drop(db);
        run_national_brazil_etl(
            &opts.db_path,
            &opts.static_dir,
            opts.online,
            &opts.signing_seed,
        )
        .await
    };
    match etl_res {
        Ok(report) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| String::from("{}"))
            );
        }
        Err(err) => {
            eprintln!("Erro no ETL Nacional Brasil: {err}");
            std::process::exit(1);
        }
    }
}

fn parse_trusted_signers_json(raw: &str) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from("JSON de assinantes confiáveis está vazio."));
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("JSON inválido de assinante PQC confiável: {e}"))?;
    let pks: Vec<capiba_store::pqc::HybridPublicKeyInfo> = if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| format!("Lista de HybridPublicKeyInfo inválida: {e}"))?
    } else {
        let one: capiba_store::pqc::HybridPublicKeyInfo = serde_json::from_value(val)
            .map_err(|e| format!("Objeto HybridPublicKeyInfo inválido: {e}"))?;
        vec![one]
    };
    if pks.is_empty() {
        return Err(String::from(
            "Lista de assinantes PQC confiáveis não pode ser vazia.",
        ));
    }
    Ok(pks)
}

fn resolve_trusted_bundle_signers_with_env(
    pk_json_path: Option<&Path>,
    env_signers_json: Option<&str>,
    allow_unsigned_dev: bool,
    is_debug_build: bool,
    capiba_env: Option<&str>,
) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    if let Some(path) = pk_json_path {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "Falha ao ler --trusted-signer-pk-json '{}': {e}",
                path.display()
            )
        })?;
        return parse_trusted_signers_json(&raw);
    }
    if let Some(raw_env) = env_signers_json.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_trusted_signers_json(raw_env);
    }
    if allow_unsigned_dev {
        let is_prod = capiba_env
            .map(str::trim)
            .is_some_and(|v| v.eq_ignore_ascii_case("prod") || v.eq_ignore_ascii_case("production"));
        if !is_debug_build || is_prod {
            return Err(String::from(
                "Recusado (fail-closed): --allow-unsigned-dev-bundle é proibido em builds release ou CAPIBA_ENV=prod/production.",
            ));
        }
        return Ok(Vec::new());
    }
    Err(String::from(
        "Informe --trusted-signer-pk-json <path> (ou CAPIBA_TRUSTED_BUNDLE_SIGNERS_FILE / CAPIBA_TRUSTED_BUNDLE_SIGNERS_JSON), ou use --allow-unsigned-dev-bundle apenas em desenvolvimento local (debug).",
    ))
}

fn resolve_trusted_bundle_signers(
    pk_json_path: Option<&Path>,
    env_signers_json: Option<&str>,
    allow_unsigned_dev: bool,
) -> Result<Vec<capiba_store::pqc::HybridPublicKeyInfo>, String> {
    let capiba_env = capiba_store::env_file::get_env_var("CAPIBA_ENV");
    resolve_trusted_bundle_signers_with_env(
        pk_json_path,
        env_signers_json,
        allow_unsigned_dev,
        cfg!(debug_assertions),
        capiba_env.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::pqc::HybridKeypair;

    #[test]
    fn apply_corpus_bundle_custody_fails_closed_without_trusted_signers() {
        let err = resolve_trusted_bundle_signers_with_env(None, None, false, true, None)
            .expect_err("must fail-closed without trusted signers");
        assert!(err.contains("--trusted-signer-pk-json"));
    }

    #[test]
    fn apply_corpus_bundle_custody_allows_dev_opt_in_only_in_non_prod_debug() {
        let pks = resolve_trusted_bundle_signers_with_env(None, None, true, true, Some("dev"))
            .expect("explicit debug non-prod opt-in succeeds");
        assert!(pks.is_empty());

        let err_rel =
            resolve_trusted_bundle_signers_with_env(None, None, true, false, Some("dev"))
                .expect_err("release build must refuse --allow-unsigned-dev-bundle");
        assert!(err_rel.contains("proibido em builds release"));

        let err_prod =
            resolve_trusted_bundle_signers_with_env(None, None, true, true, Some("production"))
                .expect_err("CAPIBA_ENV=production must refuse --allow-unsigned-dev-bundle");
        assert!(err_prod.contains("CAPIBA_ENV=prod/production"));
    }

    #[test]
    fn apply_corpus_bundle_custody_parses_single_and_array_public_keys_and_rejects_malformed() {
        let kp = HybridKeypair::from_seed_material("wave2a-test-seed").expect("kp");
        let pk = kp.public_key_info();
        let tmp = std::env::temp_dir().join(format!(
            "capiba_wave2a_pk_parse_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");

        let single_path = tmp.join("single.json");
        std::fs::write(&single_path, serde_json::to_string(&pk).unwrap()).expect("write single");
        let parsed_single =
            resolve_trusted_bundle_signers_with_env(Some(&single_path), None, false, false, None)
                .expect("parse single");
        assert_eq!(parsed_single.len(), 1);
        assert_eq!(
            parsed_single[0].key_fingerprint_sha256,
            pk.key_fingerprint_sha256
        );

        let arr_json = serde_json::to_string(&vec![pk.clone()]).unwrap();
        let parsed_arr =
            resolve_trusted_bundle_signers_with_env(None, Some(&arr_json), false, false, None)
                .expect("parse array");
        assert_eq!(parsed_arr.len(), 1);
        assert_eq!(
            parsed_arr[0].key_fingerprint_sha256,
            pk.key_fingerprint_sha256
        );

        assert!(
            resolve_trusted_bundle_signers_with_env(None, Some("[]"), false, false, None).is_err()
        );
        assert!(
            resolve_trusted_bundle_signers_with_env(None, Some("{bad"), false, false, None)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn apply_corpus_bundle_cli_path_cryptographically_rejects_unsigned_bundle_when_trusted_pk_configured() {
        let kp = HybridKeypair::from_seed_material("wave2a-e2e-trusted").expect("kp");
        let tmp = std::env::temp_dir().join(format!(
            "capiba_wave2a_e2e_bundle_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let src_db = tmp.join("src.db");
        let src_static = tmp.join("src_static");
        let dst_db = tmp.join("dst.db");
        let dst_static = tmp.join("dst_static");
        let bundle_dir = tmp.join("bundle");
        let staging_dir = tmp.join("staging");
        let pk_json_path = tmp.join("trusted_pk.json");

        capiba_etl::run_offline_fixture(&src_db, &src_static).expect("seed src");
        capiba_etl::run_offline_fixture(&dst_db, &dst_static).expect("seed dst");

        let src_sql = CivicSqlDb::open_sqlite(&src_db).expect("open src");
        export_corpus_bundle_db(&src_sql, &src_static, &bundle_dir, None)
            .expect("export unsigned bundle");

        std::fs::write(
            &pk_json_path,
            serde_json::to_string(&kp.public_key_info()).unwrap(),
        )
        .expect("write pk json");
        let trusted =
            resolve_trusted_bundle_signers_with_env(Some(&pk_json_path), None, false, false, None)
                .expect("resolve trusted pk");

        let dst_sql = CivicSqlDb::open_sqlite(&dst_db).expect("open dst");
        let err = apply_corpus_bundle_db(
            &dst_sql,
            "dst.db",
            &staging_dir,
            &dst_static,
            &bundle_dir,
            &trusted,
        )
        .expect_err("unsigned bundle must be cryptographically rejected when trusted_pks is non-empty");
        let msg = err.to_string();
        assert!(
            msg.contains("sem assinatura PQC"),
            "unexpected error for unsigned bundle: {msg}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
