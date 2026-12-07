//! CLI dispatch for social, health, education, culture, connectivity, and outcomes connectors.

use std::path::Path;

use capiba_etl::connectors::anatel::sync_anatel_db;
use capiba_etl::connectors::channels::seed_verified_federal_channels_db;
use capiba_etl::connectors::cnes::{sync_cnes_batch_db, sync_cnes_bulk_db};
use capiba_etl::connectors::cultural_maps::{
    import_mapas_culturais_json_db, sync_mapas_culturais_db,
};
use capiba_etl::connectors::datasus_sih_od::sync_datasus_sih_od_db;
use capiba_etl::connectors::fnde_pnae::sync_fnde_pnae_db;
use capiba_etl::connectors::ibge_munic_sinisa_s2id::{sync_isp_rj_db, sync_salic_db};
use capiba_etl::connectors::inep::{import_inep_schools_csv_db, sync_inep_schools_db};
use capiba_etl::connectors::inep_education_indicators::sync_inep_indicadores_db;
use capiba_etl::connectors::inep_teacher_management::sync_inep_teacher_management_db;
use capiba_etl::connectors::infodengue::sync_infodengue_db;
use capiba_etl::connectors::inss_aeat_work_accidents::sync_inss_aeat_db;
use capiba_etl::connectors::mte_forced_labor_registry::sync_mte_lista_suja_db;
use capiba_etl::connectors::oscs::sync_oscs_ipea_db;
use capiba_etl::connectors::outcomes::sync_outcomes_batch_db;
use capiba_etl::connectors::senappen_sisdepen::sync_senappen_sisdepen_db;
use capiba_etl::connectors::sipia::sync_sipia_cts_db;
use capiba_etl::connectors::srag_datasus::sync_srag_datasus_db;
use capiba_etl::connectors::suas::sync_suas_mds_db;
use capiba_store::sql_db::CivicSqlDb;

use super::args::{CommonCliOpts, SocialAction};
use super::emit_json_result;

pub async fn dispatch(db: &CivicSqlDb, opts: &CommonCliOpts, action: SocialAction) -> i32 {
    let raw_dir = Path::new("data/raw");
    let online = opts.etl.online;
    let uf = opts.uf.as_deref();

    match action {
        SocialAction::SyncSuas => emit_json_result(
            sync_suas_mds_db(db, raw_dir, uf, online).await,
            "Erro ao sincronizar SAGI/MDS CadSUAS",
        ),
        SocialAction::SyncOscs => emit_json_result(
            sync_oscs_ipea_db(db, raw_dir, uf, online).await,
            "Erro ao sincronizar Mapa das OSCs (IPEA)",
        ),
        SocialAction::SyncInep => emit_json_result(
            sync_inep_schools_db(db, raw_dir, uf, online).await,
            "Erro ao sincronizar INEP Censo Escolar",
        ),
        SocialAction::SyncSipia => emit_json_result(
            sync_sipia_cts_db(db, raw_dir, uf, online).await,
            "Erro ao sincronizar SIPIA / Conselhos Tutelares",
        ),
        SocialAction::SyncCnesBulk => emit_json_result(
            sync_cnes_bulk_db(db, raw_dir, uf, online).await,
            "Erro ao sincronizar CNES Bulk FTP/DataSUS",
        ),
        SocialAction::SyncCnes => emit_json_result(
            sync_cnes_batch_db(db, online, uf, opts.batch_limit).await,
            "Erro ao sincronizar CNES/DataSUS",
        ),
        SocialAction::SyncAnatel => emit_json_result(
            sync_anatel_db(db, raw_dir, online, opts.anatel_fixa_only).await,
            "Erro ao sincronizar ANATEL Conectividade",
        ),
        SocialAction::SyncSalic => emit_json_result(
            sync_salic_db(db, raw_dir, online, uf, opts.batch_limit).await,
            "Erro ao sincronizar SALIC API",
        ),
        SocialAction::SyncIspRj => emit_json_result(
            sync_isp_rj_db(db, raw_dir, online).await,
            "Erro ao sincronizar ISP-RJ Segurança Pública",
        ),
        SocialAction::SyncInfodengue => {
            let current_year = i64::from(chrono::Datelike::year(&chrono::Utc::now()));
            let years_window = if opts.years.is_empty() {
                (current_year - 1, current_year)
            } else {
                let y0 = *opts.years.iter().min().unwrap_or(&(current_year - 1));
                let y1 = *opts.years.iter().max().unwrap_or(&current_year);
                (y0, y1)
            };
            let limit = opts.batch_limit.unwrap_or(100);
            emit_json_result(
                sync_infodengue_db(db, uf, limit, years_window, online).await,
                "Erro ao sincronizar InfoDengue / Fiocruz",
            )
        }
        SocialAction::SyncMteListaSuja => emit_json_result(
            sync_mte_lista_suja_db(db, uf, online).await,
            "Erro ao sincronizar MTE Lista Suja",
        ),
        SocialAction::SyncInepIndicadores => emit_json_result(
            sync_inep_indicadores_db(db, uf, online).await,
            "Erro ao sincronizar INEP Indicadores Educacionais",
        ),
        SocialAction::SyncSrag => emit_json_result(
            sync_srag_datasus_db(db, uf, &opts.years, online).await,
            "Erro ao sincronizar OpenDataSUS SRAG",
        ),
        SocialAction::SyncInepTeacherManagement => emit_json_result(
            sync_inep_teacher_management_db(db, uf, online).await,
            "Failed to sync INEP teacher/management indicators (AFD/ATU/ICG/IRD)",
        ),
        SocialAction::SyncFndePnae => emit_json_result(
            sync_fnde_pnae_db(db, raw_dir, uf, &opts.years, online).await,
            "Failed to sync FNDE PNAE family-farming indicators",
        ),
        SocialAction::SyncSenappenSisdepen => emit_json_result(
            sync_senappen_sisdepen_db(db, raw_dir, uf, &opts.years, online).await,
            "Failed to sync SENAPPEN SISDEPEN prison capacity/custody",
        ),
        SocialAction::SyncInssAeat => emit_json_result(
            sync_inss_aeat_db(db, raw_dir, uf, online).await,
            "Failed to sync INSS AEAT work accidents",
        ),
        SocialAction::SyncDatasusSihOd => emit_json_result(
            sync_datasus_sih_od_db(db, raw_dir, uf, &opts.years, online).await,
            "Failed to sync DATASUS SIH/SUS origin-destination matrix",
        ),
        SocialAction::SyncOutcomes { all } => {
            let _ = seed_verified_federal_channels_db(db);
            emit_json_result(
                sync_outcomes_batch_db(db, online, !all).await,
                "Erro ao sincronizar resultados IDEB/SIM/PIB",
            )
        }
        SocialAction::ImportMapasCulturais(json_p) => emit_json_result(
            import_mapas_culturais_json_db(db, &json_p, uf),
            "Erro ao importar JSON Mapas Culturais",
        ),
        SocialAction::SyncMapasCulturais => emit_json_result(
            sync_mapas_culturais_db(db, uf, opts.batch_limit, online).await,
            "Erro ao sincronizar Mapas Culturais / MinC",
        ),
        SocialAction::ImportInep(csv) => emit_json_result(
            import_inep_schools_csv_db(db, &csv),
            "Erro ao importar CSV INEP",
        ),
    }
}
