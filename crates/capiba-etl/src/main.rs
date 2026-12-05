#![forbid(unsafe_code)]

use std::path::PathBuf;

use capiba_etl::connectors::channels::seed_verified_federal_channels;
use capiba_etl::connectors::hero_bank::sync_capitals_hero_bank;
use capiba_etl::connectors::ibge::ingest_ibge_official_bairros;
use capiba_etl::connectors::ibge_malhas_bairros::{
    sync_ibge_bairros_geojson, sync_ibge_multilayer_rural_batch,
};
use capiba_etl::connectors::inep::{import_inep_schools_csv, sync_inep_schools};
use capiba_etl::connectors::mapas_culturais::{
    import_mapas_culturais_json, sync_mapas_culturais,
};
use capiba_etl::connectors::oscs::sync_oscs_ipea;
use capiba_etl::connectors::outcomes::sync_outcomes_batch;
use capiba_etl::connectors::pncp::sync_pncp_and_qsa;
use capiba_etl::connectors::qsa::sync_qsa_for_contractors;
use capiba_etl::connectors::senado::ingest_senado_mandates;
use capiba_etl::connectors::sipia::sync_sipia_cts;
use capiba_etl::connectors::suas::sync_suas_mds;
use capiba_etl::connectors::tse::{
    TseDumpSyncInput, import_tse_candidates_csv, sync_tse_cycles, sync_tse_dump,
};
use capiba_etl::corpus_bundle::{apply_corpus_bundle, export_corpus_bundle};
use capiba_etl::lakehouse_sync::sync_lakehouse;
use capiba_etl::maintenance::{
    migrate_identity, purge_synthetic, re_enrich_offline,
};
use capiba_etl::national::orchestrator::{
    ActivateMunicipalityInput, DEFAULT_MIN_ACTIVATION_POPULATION,
    activate_municipalities_above_population, activate_municipality, run_national_brazil_etl,
    sync_ibge_national_catalog,
};
use capiba_etl::EtlOptions;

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
    ) {
        return None;
    }
    let cmd = raw_args.next()?;

    match cmd.as_str() {
        "purge-synthetic" | "migrate-identity" => {
            let mut db_path: Option<PathBuf> = None;
            let mut identity_db_path: Option<PathBuf> = None;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => {
                        db_path = raw_args.next().map(PathBuf::from);
                    }
                    "--identity-db" => {
                        identity_db_path = raw_args.next().map(PathBuf::from);
                    }
                    _ => {}
                }
            }

            let Some(db) = db_path else {
                eprintln!("Uso: capiba-etl {cmd} --db <caminho_db>");
                return Some(1);
            };

            if cmd == "purge-synthetic" {
                return match purge_synthetic(&db) {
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

            let Some(id_db) = identity_db_path else {
                eprintln!(
                    "Uso: capiba-etl migrate-identity --db <public_db> --identity-db <identity_db>"
                );
                return Some(1);
            };
            match migrate_identity(&db, &id_db) {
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
            let mut cand_zip: Option<PathBuf> = None;
            let mut votes_zip: Option<PathBuf> = None;
            let mut year: Option<i64> = None;
            let mut expected_cand_sha256: Option<String> = None;
            let mut expected_votes_sha256: Option<String> = None;
            let mut uf_filter: Option<String> = None;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
                    "--cand-zip" => cand_zip = raw_args.next().map(PathBuf::from),
                    "--votes-zip" => votes_zip = raw_args.next().map(PathBuf::from),
                    "--year" => {
                        year = raw_args.next().and_then(|v| v.trim().parse::<i64>().ok());
                    }
                    "--expected-cand-sha256" => expected_cand_sha256 = raw_args.next(),
                    "--expected-votes-sha256" => expected_votes_sha256 = raw_args.next(),
                    "--uf" => uf_filter = raw_args.next(),
                    _ => {}
                }
            }

            let (Some(db), Some(cand), Some(yr)) = (db_path, cand_zip, year) else {
                eprintln!(
                    "Uso: capiba-etl sync-tse-dump --db <path> --cand-zip <zip> [--votes-zip <zip>] --year <2022|2024|2026> [--expected-cand-sha256 <hex>] [--expected-votes-sha256 <hex>]"
                );
                return Some(1);
            };

            let input = TseDumpSyncInput {
                cand_zip: &cand,
                votes_zip: votes_zip.as_deref(),
                year: yr,
                expected_cand_sha256: expected_cand_sha256.as_deref(),
                expected_votes_sha256: expected_votes_sha256.as_deref(),
                uf_filter: uf_filter.as_deref(),
            };
            match sync_tse_dump(&db, &input) {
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
            let mut static_dir: Option<PathBuf> = None;
            let mut limit: Option<usize> = None;
            let mut online = false;
            let mut dry_run = false;

            while let Some(arg) = raw_args.next() {
                match arg.as_str() {
                    "--db" | "--db-path" => db_path = raw_args.next().map(PathBuf::from),
                    "--static-dir" => static_dir = raw_args.next().map(PathBuf::from),
                    "--limit" => {
                        limit = raw_args.next().and_then(|v| v.trim().parse::<usize>().ok());
                    }
                    "--online" => online = true,
                    "--dry-run" => dry_run = true,
                    _ => {}
                }
            }

            let Some(db) = db_path else {
                eprintln!(
                    "Uso: capiba-etl re-enrich-offline --db <path> --static-dir <dir> [--limit <N>] [--online] [--dry-run]"
                );
                return Some(1);
            };
            let stat = static_dir.unwrap_or_else(|| EtlOptions::default().static_dir);

            match re_enrich_offline(&db, &stat, limit, online, dry_run).await {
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
    let mut sync_outcomes = false;
    let mut sync_outcomes_all = false;
    let mut sync_pncp = false;
    let mut sync_tse = false;
    let mut sync_suas = false;
    let mut sync_oscs = false;
    let mut sync_inep = false;
    let mut sync_sipia = false;
    let mut tse_years: Vec<i64> = Vec::new();
    let mut import_tse_cand: Option<PathBuf> = None;
    let mut import_inep: Option<PathBuf> = None;
    let mut export_corpus_dir: Option<PathBuf> = None;
    let mut apply_corpus_dir: Option<PathBuf> = None;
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
            "--sync-outcomes" => sync_outcomes = true,
            "--sync-outcomes-all" => sync_outcomes_all = true,
            "--sync-pncp" => sync_pncp = true,
            "--sync-tse" => sync_tse = true,
            "--sync-suas" => sync_suas = true,
            "--sync-oscs" => sync_oscs = true,
            "--sync-inep" => sync_inep = true,
            "--sync-sipia" => sync_sipia = true,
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
            "--import-inep" => import_inep = args.next().map(PathBuf::from),
            "--export-corpus-bundle" => export_corpus_dir = args.next().map(PathBuf::from),
            "--apply-corpus-bundle" => apply_corpus_dir = args.next().map(PathBuf::from),
            "--signing-seed" => signing_seed_arg = args.next(),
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

    if sync_lakehouse_flag {
        match sync_lakehouse(&opts.db_path, &opts.static_dir, lakehouse_dir_arg.as_deref()).await {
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
        match export_corpus_bundle(&opts.db_path, &opts.static_dir, &out_dir, seed.as_deref()) {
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
        match apply_corpus_bundle(&opts.db_path, &opts.static_dir, &in_dir, &[]) {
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
        match activate_municipalities_above_population(
            &opts.db_path,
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
        match sync_suas_mds(
            &opts.db_path,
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
        match sync_oscs_ipea(
            &opts.db_path,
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
        match sync_inep_schools(
            &opts.db_path,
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
        match sync_sipia_cts(
            &opts.db_path,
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

    if sync_pncp {
        match sync_pncp_and_qsa(&opts.db_path, opts.online, city_uf.as_deref(), 5).await {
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
        match sync_tse_cycles(
            &opts.db_path,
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
                eprintln!("Erro ao sincronizar ciclos TSE (2022/2024/2026): {err}");
                std::process::exit(1);
            }
        }
    }

    if sync_outcomes || sync_outcomes_all {
        if let Ok(conn) = capiba_store::db::open_connection(&opts.db_path) {
            let _ = seed_verified_federal_channels(&conn);
        }
        match sync_outcomes_batch(&opts.db_path, opts.online, !sync_outcomes_all).await {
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
        match import_mapas_culturais_json(&opts.db_path, &json_p, city_uf.as_deref()) {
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
        match sync_mapas_culturais(&opts.db_path, city_uf.as_deref(), batch_limit, opts.online)
            .await
        {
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
        match sync_ibge_multilayer_rural_batch(
            &opts.db_path,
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
        match sync_ibge_bairros_geojson(
            &opts.db_path,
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
        match ingest_ibge_official_bairros(&opts.db_path, opts.online).await {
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
        match ingest_senado_mandates(&opts.db_path, opts.online).await {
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

    if sync_qsa {
        match sync_qsa_for_contractors(&opts.db_path, opts.online, 50).await {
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
        match import_tse_candidates_csv(&opts.db_path, &csv) {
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

    if let Some(csv) = import_inep {
        match import_inep_schools_csv(&opts.db_path, &csv) {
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
        match sync_ibge_national_catalog(&opts.db_path, opts.online).await {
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
        match activate_municipality(&opts.db_path, &opts.static_dir, &input).await {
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

    if !explicit_db_path {
        opts.db_path = PathBuf::from("data/capiba_brasil.db");
    }
    match run_national_brazil_etl(
        &opts.db_path,
        &opts.static_dir,
        opts.online,
        &opts.signing_seed,
    )
    .await
    {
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
