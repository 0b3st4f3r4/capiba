#![forbid(unsafe_code)]

//! Pure-Rust ETL pipeline for Capiba: official primary connectors across Brazil's 6 public
//! data axes (Zero synthetic data in production), national orchestration, on-demand municipal
//! enrichment, and deterministic offline Recife fixture.

pub mod common;
pub mod connectors;
pub mod corpus_bundle;
pub mod lakehouse_sync;
pub mod maintenance;
pub mod national;
pub mod offline_fixture;

pub use crate::lakehouse_sync::{
    LakehouseSyncReport, default_lakehouse_dir, sync_lakehouse_from_db,
    sync_lakehouse_from_db_with_embedder,
};
#[cfg(feature = "sqlite")]
pub use crate::lakehouse_sync::{sync_lakehouse, sync_lakehouse_with_embedder};

pub use crate::national::city_detail::{
    EnrichCityParams, EnrichCityResult, enrich_municipality_full_detail_db,
    municipality_has_full_detail_db,
};
#[cfg(feature = "sqlite")]
pub use crate::national::city_detail::{
    enrich_municipality_full_detail, municipality_has_full_detail,
};
pub use crate::national::orchestrator::{
    ActivateMunicipalityInput, ActivateMunicipalityReport, ActivatePopBatchReport, BRAZIL_STATES,
    DEFAULT_MIN_ACTIVATION_POPULATION, EXTRA_HUB_CITIES, IBGE_ALL_MUNICIPALITIES_URL,
    NationalEtlReport, NationalEtlRunOptions, StateDef,
    activate_municipalities_above_population_db, activate_municipality_db,
    ensure_national_foundation_db, ensure_state_scaffolding_db,
    extract_municipality_geojson_from_state, find_state_by_ibge_prefix, find_state_by_uf,
    reverse_lookup_brazil_city, run_national_brazil_etl_db,
    run_national_brazil_etl_db_with_options, seed_fallback_municipalities_catalog_db,
    sync_ibge_national_catalog_db,
};
#[cfg(feature = "sqlite")]
pub use crate::national::orchestrator::{
    activate_municipalities_above_population, activate_municipality, ensure_national_foundation,
    ensure_state_scaffolding, run_national_brazil_etl, run_national_brazil_etl_with_options,
    seed_fallback_municipalities_catalog, sync_ibge_national_catalog,
};
pub use crate::offline_fixture::{
    EtlOptions, EtlRunReport, run_offline_fixture_db, run_offline_fixture_db_with_seed,
};
#[cfg(feature = "sqlite")]
pub use crate::offline_fixture::run_offline_fixture;

/// Reexports de compatibilidade para consumidores legados (`capiba-api`).
pub mod brazil {
    pub use crate::national::orchestrator::*;
}

/// Reexports de compatibilidade para consumidores legados (`capiba-api`).
pub mod city_detail {
    pub use crate::common::provenance::OfficialFetchOutcome;
    pub use crate::connectors::cnes::{CnesFacility, fetch_cnes_public_facilities};
    pub use crate::connectors::ibge::{
        Censo2022Ages, IBGE_DIVISIONS_FILE, IbgeDivisionsIndex, MunDivisions,
        fetch_all_ibge_divisions, fetch_ibge_censo2022_ages, load_or_fetch_city_divisions,
    };
    pub use crate::connectors::siconfi::{SiconfiLoaRow, fetch_siconfi_loa};
    pub use crate::national::city_detail::*;
}

/// Reexports de compatibilidade para consumidores legados (`capiba-api`).
pub mod fase2 {
    pub use crate::common::provenance::BatchImportReport;
    pub use crate::connectors::amendments::{
        TransfereGovEmenda, fetch_transferegov_emendas_for_city, persist_transferegov_emendas_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::amendments::persist_transferegov_emendas;
    pub use crate::connectors::channels::{
        AuditedRfbPncpChannelException, ChannelDispatchDecision, ChannelDispatchSyncReport,
        enforce_channel_dispatch_policy_db, evaluate_channel_dispatch_policy,
        is_non_gov_institutional_domain, is_official_brazilian_domain,
        upsert_authority_channel_with_policy_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::channels::enforce_channel_dispatch_policy;
    pub use crate::connectors::fiscal_flow::{
        FiscalFlowSyncReport, backfill_contractors_cnpj_root8_db, sync_fiscal_flow_edges_db,
    };
    pub use crate::connectors::ibge_regic_risk_consortia::{
        MunicConsortiaSyncReport, sync_munic_consortia_and_hub_capture_db,
    };
    pub use crate::connectors::jurisdiction_meshes::{
        ClassIiSyncReport, IntraurbanSanitationSyncReport, OFFICIAL_34_DSEIS,
        compute_and_persist_intraurban_sanitation_gaps_db, seed_class_ii_federal_authorities_db,
        sync_class_ii_jurisdiction_meshes_db,
    };
    pub use crate::connectors::ibge::{
        IbgeBairrosReport, ingest_ibge_official_bairros_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::ibge::ingest_ibge_official_bairros;
    pub use crate::connectors::ibge_neighborhood_geometries::{
        IbgeBairrosGeoJsonReport, ensure_municipality_multilayer_geojson_db,
        sync_ibge_bairros_geojson_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::ibge_neighborhood_geometries::{
        ensure_municipality_multilayer_geojson, sync_ibge_bairros_geojson,
    };
    pub use crate::connectors::inep::import_inep_schools_csv_db;
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::inep::import_inep_schools_csv;
    pub use crate::connectors::qsa::{
        QsaCompanyResult, QsaPartner, QsaSyncReport, fetch_rfb_qsa_for_cnpj,
        sync_qsa_for_contractors_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::qsa::sync_qsa_for_contractors;
    pub use crate::connectors::federal_senate::{
        SenadoIngestReport, ingest_senado_mandates_db,
    };
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::federal_senate::ingest_senado_mandates;
    pub use crate::connectors::tse::import_tse_candidates_csv_db;
    #[cfg(feature = "sqlite")]
    pub use crate::connectors::tse::import_tse_candidates_csv;
}
