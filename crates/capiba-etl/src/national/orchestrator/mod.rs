//! Brazilian National Catalog (27 UFs + 5,570 municipalities via IBGE) and Universal
//! Municipality Provisioner: activates any city on demand (online via official IBGE APIs
//! or offline with deterministic fallback), generating territorial mesh, GeoJSON, Censo 2022
//! indicators, and the complete institutional graph.

mod activation;
mod catalog;
mod national_run;
mod scaffolding;

pub use activation::{
    ActivateMunicipalityInput, ActivateMunicipalityReport, activate_municipality,
    activate_municipality_db, extract_municipality_geojson_from_state, reverse_lookup_brazil_city,
};
pub use catalog::{
    BRAZIL_STATES, EXTRA_HUB_CITIES, IBGE_ALL_MUNICIPALITIES_URL, StateDef,
    find_state_by_ibge_prefix, find_state_by_uf, seed_fallback_municipalities_catalog,
    seed_fallback_municipalities_catalog_db, sync_ibge_national_catalog,
    sync_ibge_national_catalog_db,
};
pub use national_run::{
    ActivatePopBatchReport, DEFAULT_MIN_ACTIVATION_POPULATION, NationalEtlReport,
    NationalEtlRunOptions, activate_municipalities_above_population,
    activate_municipalities_above_population_db, run_national_brazil_etl,
    run_national_brazil_etl_db, run_national_brazil_etl_db_with_options,
    run_national_brazil_etl_with_options,
};
pub use scaffolding::{
    ensure_national_foundation, ensure_national_foundation_db, ensure_state_scaffolding,
    ensure_state_scaffolding_db,
};
