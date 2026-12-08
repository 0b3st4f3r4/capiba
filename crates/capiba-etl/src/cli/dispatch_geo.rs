//! CLI dispatch for geographic, IBGE census, environment, lakehouse, corpus bundle, and national ETL actions.

use std::path::{Path, PathBuf};

use capiba_etl::connectors::ana_snisb::sync_ana_snisb_db;
use capiba_etl::connectors::aneel_decfec::sync_aneel_decfec_db;
use capiba_etl::connectors::civil_registry::sync_registro_civil_db;
use capiba_etl::connectors::facility_geo::sync_facility_geo_db;
use capiba_etl::connectors::ibge::{
    ingest_ibge_official_bairros_db, sync_ibge_censo2022_ages_batch_db,
};
use capiba_etl::connectors::ibge_biomes::sync_ibge_biomas_db;
use capiba_etl::connectors::ibge_extras::sync_ibge_censo_extras_db;
use capiba_etl::connectors::ibge_munic_sinisa_s2id::{
    sync_atlas_s2id_db, sync_ibge_munic_db, sync_sinisa_2023_db,
};
use capiba_etl::connectors::ibge_neighborhood_geometries::{
    sync_ibge_bairros_geojson_db, sync_ibge_multilayer_rural_batch_db,
};
use capiba_etl::connectors::ibge_regic_risk_consortia::sync_ibge_regic_risk_consortia_db;
use capiba_etl::connectors::ibge_sidra_housing_agro::sync_ibge_sidra_7b_db;
use capiba_etl::connectors::ipea_inpe::sync_ipea_inpe_db;
use capiba_etl::corpus_bundle::{apply_corpus_bundle_db, export_corpus_bundle_db};
use capiba_etl::lakehouse_sync::sync_lakehouse_from_db;
use capiba_etl::national::orchestrator::{
    ActivateMunicipalityInput, NationalEtlRunOptions, activate_municipalities_above_population_db,
    activate_municipality_db, run_national_brazil_etl_db_with_options,
    sync_ibge_national_catalog_db,
};
#[cfg(feature = "sqlite")]
use capiba_etl::national::orchestrator::run_national_brazil_etl_with_options;
use capiba_store::sql_db::CivicSqlDb;
use serde_json::json;

use super::args::{CommonCliOpts, GeoAction};
use super::custody::resolve_trusted_bundle_signers;
use super::emit_json_result;

pub async fn dispatch(
    db: CivicSqlDb,
    db_label: &str,
    opts: &mut CommonCliOpts,
    is_postgres: bool,
    action: GeoAction,
) -> i32 {
    let raw_dir = Path::new("data/raw");
    let online = opts.etl.online;
    let uf = opts.uf.as_deref();

    match action {
        GeoAction::SyncLakehouse => emit_json_result(
            sync_lakehouse_from_db(&db, &opts.etl.static_dir, opts.lakehouse_dir.as_deref()).await,
            "Erro ao sincronizar Lakehouse",
        ),
        GeoAction::ExportCorpusBundle(out_dir) => {
            let seed = opts
                .signing_seed_arg
                .clone()
                .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_CORPUS_SIGNING_SEED"))
                .or_else(|| capiba_store::env_file::get_env_var("CAPIBA_SIGNING_SEED"));
            emit_json_result(
                export_corpus_bundle_db(&db, &opts.etl.static_dir, &out_dir, seed.as_deref()),
                "Erro ao exportar pacote corpus",
            )
        }
        GeoAction::ApplyCorpusBundle(in_dir) => {
            let env_signers_json =
                capiba_store::env_file::get_env_var("CAPIBA_TRUSTED_BUNDLE_SIGNERS_JSON");
            let env_signers_file =
                capiba_store::env_file::get_env_var("CAPIBA_TRUSTED_BUNDLE_SIGNERS_FILE")
                    .map(PathBuf::from);
            let pk_file = opts
                .trusted_signer_pk_json
                .as_deref()
                .or(env_signers_file.as_deref());
            let trusted_pks = match resolve_trusted_bundle_signers(
                pk_file,
                env_signers_json.as_deref(),
                opts.allow_unsigned_dev_bundle,
            ) {
                Ok(pks) => pks,
                Err(err) => {
                    eprintln!("Custódia PQC falhou-fechado em --apply-corpus-bundle: {err}");
                    return 1;
                }
            };
            if trusted_pks.is_empty() {
                eprintln!(
                    "AVISO [dev]: --allow-unsigned-dev-bundle ativo; aplicando corpus sem lista de assinantes PQC confiáveis."
                );
            }
            let staging_dir = in_dir.join(".staging");
            emit_json_result(
                apply_corpus_bundle_db(
                    &db,
                    db_label,
                    &staging_dir,
                    &opts.etl.static_dir,
                    &in_dir,
                    &trusted_pks,
                ),
                "Erro ao aplicar pacote corpus",
            )
        }
        GeoAction::ActivateAbovePop(min_pop) => emit_json_result(
            activate_municipalities_above_population_db(&db, &opts.etl.static_dir, min_pop, online)
                .await,
            &format!("Erro ao ativar municípios acima de {min_pop} habitantes"),
        ),
        GeoAction::SyncIbge9514 => emit_json_result(
            sync_ibge_censo2022_ages_batch_db(&db, online, false).await,
            "Erro ao sincronizar IBGE Censo 2022 (Tabela 9514)",
        ),
        GeoAction::SyncIbgeExtras => emit_json_result(
            sync_ibge_censo_extras_db(&db, online).await,
            "Erro ao sincronizar IBGE Censo 2022 Extras",
        ),
        GeoAction::SyncRegistroCivil => emit_json_result(
            sync_registro_civil_db(&db, raw_dir, online, uf, &opts.years).await,
            "Erro ao sincronizar IBGE Registro Civil (2609/2684)",
        ),
        GeoAction::SyncFacilityGeo => emit_json_result(
            sync_facility_geo_db(
                &db,
                &opts.etl.static_dir,
                raw_dir,
                online,
                opts.download_missing,
                uf,
            )
            .await,
            "Erro ao reatribuir equipamentos via Point-in-Polygon",
        ),
        GeoAction::SyncIbgeMunic => emit_json_result(
            sync_ibge_munic_db(&db, raw_dir, online, uf).await,
            "Erro ao sincronizar IBGE MUNIC 2023/2024",
        ),
        GeoAction::SyncAtlasS2id => emit_json_result(
            sync_atlas_s2id_db(&db, raw_dir, online, uf).await,
            "Erro ao sincronizar Atlas Digital S2iD",
        ),
        GeoAction::SyncSinisa => emit_json_result(
            sync_sinisa_2023_db(&db, raw_dir, online, uf).await,
            "Erro ao sincronizar SINISA 2023",
        ),
        GeoAction::SyncBiomas => emit_json_result(
            sync_ibge_biomas_db(&db, uf, online).await,
            "Erro ao sincronizar IBGE Biomas Municipais 2024",
        ),
        GeoAction::SyncSnisb => emit_json_result(
            sync_ana_snisb_db(&db, uf, online).await,
            "Erro ao sincronizar ANA SNISB",
        ),
        GeoAction::SyncAneelDecfec => emit_json_result(
            sync_aneel_decfec_db(&db, uf, &opts.years, online).await,
            "Erro ao sincronizar ANEEL DEC/FEC",
        ),
        GeoAction::SyncIbgeSidra7b => emit_json_result(
            sync_ibge_sidra_7b_db(&db, uf, online).await,
            "Erro ao sincronizar IBGE SIDRA Fase 7B (9856/5457/6852)",
        ),
        GeoAction::SyncIbgeRegicRiskConsortia => emit_json_result(
            sync_ibge_regic_risk_consortia_db(&db, uf, online).await,
            "Failed to sync IBGE MUNIC risk/consortia and REGIC 2018",
        ),
        GeoAction::SyncIpeaInpe { ipea, inpe } => emit_json_result(
            sync_ipea_inpe_db(&db, raw_dir, online, ipea, inpe).await,
            "Erro ao sincronizar IPEA Data / INPE BDQueimadas",
        ),
        GeoAction::SyncSetoresRurais => emit_json_result(
            sync_ibge_multilayer_rural_batch_db(
                &db,
                &opts.etl.static_dir,
                raw_dir,
                uf,
                opts.batch_limit,
                online,
            )
            .await,
            "Erro ao sincronizar distritos e setores rurais/urbanos em lote",
        ),
        GeoAction::SyncBairrosGeojson => emit_json_result(
            sync_ibge_bairros_geojson_db(&db, &opts.etl.static_dir, raw_dir, online).await,
            "Erro ao sincronizar malhas GeoJSON de bairros IBGE",
        ),
        GeoAction::SyncBairros => emit_json_result(
            ingest_ibge_official_bairros_db(&db, online).await,
            "Erro ao ingerir bairros oficiais IBGE",
        ),
        GeoAction::SyncCatalog => emit_json_result(
            sync_ibge_national_catalog_db(&db, online)
                .await
                .map(|total| json!({ "catalog_municipalities": total })),
            "Erro ao sincronizar catálogo IBGE",
        ),
        GeoAction::ActivateMunicipality => {
            let input = ActivateMunicipalityInput {
                ibge_code: opts.ibge_code.clone(),
                name: opts.city_name.clone(),
                uf: opts.uf.clone(),
                online,
            };
            emit_json_result(
                activate_municipality_db(&db, &opts.etl.static_dir, &input).await,
                "Erro ao ativar município",
            )
        }
        GeoAction::NationalBrazilEtl => {
            let run_opts = NationalEtlRunOptions {
                online: opts.etl.online,
                skip_100k_online: opts.skip_100k_online,
            };
            let etl_res = if is_postgres {
                run_national_brazil_etl_db_with_options(
                    &db,
                    &opts.etl.static_dir,
                    run_opts,
                    &opts.etl.signing_seed,
                )
                .await
            } else {
                #[cfg(feature = "sqlite")]
                {
                    if !opts.explicit_db_path {
                        opts.etl.db_path = PathBuf::from("data/capiba_brasil.db");
                    }
                    drop(db);
                    run_national_brazil_etl_with_options(
                        &opts.etl.db_path,
                        &opts.etl.static_dir,
                        run_opts,
                        &opts.etl.signing_seed,
                    )
                    .await
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    Err(capiba_store::error::StoreError::BadRequest(String::from(
                        "Backend SQLite indisponível (compilado sem `--features sqlite`).",
                    )))
                }
            };
            emit_json_result(etl_res, "Erro no ETL Nacional Brasil")
        }
    }
}
