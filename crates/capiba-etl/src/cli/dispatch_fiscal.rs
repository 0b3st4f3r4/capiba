//! CLI dispatch for fiscal, procurement, audit-court, transparency, and electoral connectors.

use std::path::Path;

use capiba_etl::connectors::amendments::sync_transferegov_emendas_batch_db;
use capiba_etl::connectors::capag::sync_capag_db;
use capiba_etl::connectors::cauc::sync_cauc_db;
use capiba_etl::connectors::cgu_amendments::sync_cgu_emendas_db;
use capiba_etl::connectors::cgu_sanctions::sync_cgu_sancoes_db;
use capiba_etl::connectors::ckan_federated::sync_ckan_catalog_db;
use capiba_etl::connectors::contract_links::sync_contract_facility_links_db;
use capiba_etl::connectors::federal_senate::ingest_senado_mandates_db;
use capiba_etl::connectors::ipca::sync_ipca_db;
use capiba_etl::connectors::ombudsman_transparency::{
    sync_falabr_lai_db, sync_falabr_ouvidorias_db, sync_querido_diario_db,
    sync_querido_diario_gazettes_db,
};
use capiba_etl::connectors::pncp::sync_pncp_and_qsa_with_limit_db;
use capiba_etl::connectors::procurement_pgfn_tcu::{
    sync_compras_gov_14133_db, sync_pgfn_divida_ativa_db, sync_tcu_certidoes_db,
    sync_transferegov_extra_db,
};
use capiba_etl::connectors::qsa::{sync_qsa_for_contractors_db, sync_rfb_qsa_bulk_db};
use capiba_etl::connectors::sadipem_pvl::sync_sadipem_pvl_db;
use capiba_etl::connectors::siconfi::{
    sync_siconfi_batch_with_options_db, sync_siconfi_rreo_batch_with_options_db,
    sync_tesouro_transferencias_db,
};
use capiba_etl::connectors::state_audit_courts::{
    sync_tce_ce_db, sync_tce_pe_db, sync_tce_rs_db, sync_tce_sp_db, sync_tcm_ba_db,
};
use capiba_etl::connectors::tse::{
    import_tse_accounts_db, import_tse_candidates_csv_db, sync_tse_cycles_db,
};
use capiba_store::sql_db::CivicSqlDb;

use super::args::{CommonCliOpts, FiscalAction};
use super::emit_json_result;

pub async fn dispatch(db: &CivicSqlDb, opts: &CommonCliOpts, action: FiscalAction) -> i32 {
    let raw_dir = Path::new("data/raw");
    let online = opts.etl.online;
    let uf = opts.uf.as_deref();

    match action {
        FiscalAction::SyncSiconfiRreo => emit_json_result(
            sync_siconfi_rreo_batch_with_options_db(
                db,
                raw_dir,
                online,
                uf,
                opts.batch_limit,
                &opts.years,
                opts.all_municipalities,
            )
            .await,
            "Erro ao sincronizar SICONFI RREO/RGF/Transferências",
        ),
        FiscalAction::SyncTesouroTransferencias => emit_json_result(
            sync_tesouro_transferencias_db(db, raw_dir, online, uf, &opts.years).await,
            "Erro ao sincronizar Tesouro CKAN Transferências",
        ),
        FiscalAction::SyncSiconfi => emit_json_result(
            sync_siconfi_batch_with_options_db(
                db,
                online,
                uf,
                opts.batch_limit,
                opts.all_municipalities,
            )
            .await,
            "Erro ao sincronizar SICONFI LOA",
        ),
        FiscalAction::SyncAmendments => emit_json_result(
            sync_transferegov_emendas_batch_db(db, online, uf).await,
            "Erro ao sincronizar Emendas TransfereGov",
        ),
        FiscalAction::SyncCguSancoes => emit_json_result(
            sync_cgu_sancoes_db(db, raw_dir, online).await,
            "Erro ao sincronizar CGU Sanções (CEIS/CNEP/CEPIM)",
        ),
        FiscalAction::SyncCapag => emit_json_result(
            sync_capag_db(db, raw_dir, online).await,
            "Erro ao sincronizar Tesouro CAPAG 2026",
        ),
        FiscalAction::SyncCguEmendas => emit_json_result(
            sync_cgu_emendas_db(db, raw_dir, online).await,
            "Erro ao sincronizar CGU Emendas Parlamentares",
        ),
        FiscalAction::SyncTcePe => {
            let yr = opts.years.first().copied().unwrap_or(2024);
            emit_json_result(
                sync_tce_pe_db(db, online, opts.batch_limit, yr).await,
                "Erro ao sincronizar TCE-PE Contratos",
            )
        }
        FiscalAction::SyncTceSp => {
            let yr = opts.years.first().copied().unwrap_or(2024);
            emit_json_result(
                sync_tce_sp_db(db, online, opts.batch_limit, yr).await,
                "Erro ao sincronizar TCE-SP Despesas",
            )
        }
        FiscalAction::SyncTceRs => emit_json_result(
            sync_tce_rs_db(db, raw_dir, online, &opts.years).await,
            "Erro ao sincronizar TCE-RS LicitaCon",
        ),
        FiscalAction::SyncTceCe => {
            let yr = opts.years.first().copied().unwrap_or(2024);
            emit_json_result(
                sync_tce_ce_db(db, online, opts.batch_limit, yr).await,
                "Erro ao sincronizar TCE-CE SIM",
            )
        }
        FiscalAction::SyncTcmBa => {
            let yr = opts.years.first().copied().unwrap_or(2024);
            emit_json_result(
                sync_tcm_ba_db(db, online, opts.batch_limit, yr).await,
                "Erro ao sincronizar TCM-BA",
            )
        }
        FiscalAction::SyncComprasGov => {
            let yr = opts.years.first().copied().unwrap_or(2025);
            emit_json_result(
                sync_compras_gov_14133_db(db, online, uf, opts.batch_limit, yr).await,
                "Erro ao sincronizar Compras.gov.br 14.133",
            )
        }
        FiscalAction::SyncPgfnDivida => emit_json_result(
            sync_pgfn_divida_ativa_db(db, raw_dir, online).await,
            "Erro ao sincronizar PGFN Dívida Ativa (SIDA)",
        ),
        FiscalAction::SyncTcuCertidoes => emit_json_result(
            sync_tcu_certidoes_db(db, online, opts.batch_limit).await,
            "Erro ao sincronizar TCU Certidões Consolidadas",
        ),
        FiscalAction::SyncTransferegovExtra => emit_json_result(
            sync_transferegov_extra_db(db, online, opts.batch_limit).await,
            "Erro ao sincronizar TransfereGov Fundo-a-Fundo & TED",
        ),
        FiscalAction::SyncFalabrOuvidorias => emit_json_result(
            sync_falabr_ouvidorias_db(db, raw_dir, online, uf, &opts.years).await,
            "Erro ao sincronizar Fala.BR e-Ouvidorias",
        ),
        FiscalAction::SyncFalabrLai => emit_json_result(
            sync_falabr_lai_db(db, uf, &opts.years, online).await,
            "Erro ao sincronizar Fala.BR e-SIC / LAI",
        ),
        FiscalAction::SyncQueridoDiario => emit_json_result(
            sync_querido_diario_db(db, raw_dir, online, uf).await,
            "Erro ao sincronizar Querido Diário",
        ),
        FiscalAction::SyncQdGazettes => {
            let lakehouse_dir = opts
                .lakehouse_dir
                .as_deref()
                .unwrap_or_else(|| Path::new("data/lakehouse"));
            let limit = opts.batch_limit.unwrap_or(30);
            emit_json_result(
                sync_querido_diario_gazettes_db(db, lakehouse_dir, uf, limit, online).await,
                "Erro ao sincronizar Querido Diário Gazettes",
            )
        }
        FiscalAction::SyncCkanCatalog => emit_json_result(
            sync_ckan_catalog_db(db, raw_dir, online).await,
            "Erro ao sincronizar Catálogo Federado CKAN",
        ),
        FiscalAction::SyncIpca => emit_json_result(
            sync_ipca_db(db, raw_dir, online).await,
            "Erro ao sincronizar série IPCA oficial",
        ),
        FiscalAction::SyncCauc => emit_json_result(
            sync_cauc_db(db, uf, online).await,
            "Erro ao sincronizar STN CAUC",
        ),
        FiscalAction::SyncSadipemPvl => emit_json_result(
            sync_sadipem_pvl_db(db, uf, online).await,
            "Erro ao sincronizar STN SADIPEM/PVL",
        ),
        FiscalAction::LinkContractFacilities => emit_json_result(
            sync_contract_facility_links_db(db),
            "Erro ao vincular contract_facilities / cnpj_root_8",
        ),
        FiscalAction::SyncPncp => emit_json_result(
            sync_pncp_and_qsa_with_limit_db(db, online, uf, 5, opts.batch_limit).await,
            "Erro ao sincronizar PNCP + QSA",
        ),
        FiscalAction::SyncTse => emit_json_result(
            sync_tse_cycles_db(db, Path::new("data/raw/tse"), &opts.years, uf, online).await,
            "Erro ao sincronizar ciclos TSE (2020/2022/2024/2026)",
        ),
        FiscalAction::SyncSenado => emit_json_result(
            ingest_senado_mandates_db(db, online).await,
            "Erro ao ingerir Senado Federal",
        ),
        FiscalAction::SyncQsaBulk => emit_json_result(
            sync_rfb_qsa_bulk_db(db, raw_dir, online).await,
            "Erro ao sincronizar RFB CNPJ/QSA Bulk",
        ),
        FiscalAction::SyncQsa => emit_json_result(
            sync_qsa_for_contractors_db(db, online, 50).await,
            "Erro ao sincronizar QSA Receita Federal",
        ),
        FiscalAction::ImportTseCand(csv) => emit_json_result(
            import_tse_candidates_csv_db(db, &csv),
            "Erro ao importar CSV TSE",
        ),
        FiscalAction::ImportTseAccounts(acc_path) => emit_json_result(
            import_tse_accounts_db(db, &acc_path, opts.years.first().copied(), uf),
            "Erro ao importar Prestação de Contas TSE",
        ),
    }
}
