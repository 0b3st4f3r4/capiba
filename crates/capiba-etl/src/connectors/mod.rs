//! Official primary connectors across Brazil's 6 public data axes
//! (Zero synthetic data policy in production).

pub mod amendments;
pub mod ana_snisb;
pub mod anatel;
pub mod aneel_decfec;
pub mod capag;
pub mod cauc;
pub mod cgu_amendments;
pub mod cgu_sanctions;
pub mod chamber_deputies;
pub mod channels;
pub mod civil_registry;
pub mod ckan_federated;
pub mod cnes;
pub mod contract_links;
pub mod cultural_maps;
pub mod facility_geo;
pub mod federal_senate;
pub mod hero_bank;
pub mod ibge;
pub mod ibge_biomes;
pub mod ibge_extras;
pub mod ibge_munic_sinisa_s2id;
pub mod ibge_neighborhood_geometries;
pub mod ibge_regic_risk_consortia;
pub mod ibge_sidra_housing_agro;
pub mod inep;
pub mod inep_education_indicators;
pub mod inep_teacher_management;
pub mod infodengue;
pub mod ipca;
pub mod ipea_inpe;
pub mod mte_forced_labor_registry;
pub mod ombudsman_transparency;
pub mod oscs;
pub mod outcomes;
pub mod pncp;
pub mod procurement_pgfn_tcu;
pub mod qsa;
pub mod sadipem_pvl;
pub mod siconfi;
pub mod sipia;
pub mod srag_datasus;
pub mod state_audit_courts;
pub mod suas;
pub mod tse;

#[cfg(test)]
pub(crate) mod test_helpers {
    use std::path::PathBuf;

    use capiba_store::db::open_connection;
    use capiba_store::ledger_repo::utc_now_iso;
    use capiba_store::territory_repo::upsert_data_provenance;

    pub(crate) fn setup_axis_b_test_db(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "capiba-axis-b-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir tmp");
        let db = base.join("test.db");
        let stat = base.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let conn = open_connection(&db).expect("open");
        let now = utc_now_iso();
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp', 'br', 'state', 'São Paulo', '35', ?1)
             ON CONFLICT DO NOTHING",
            [&now],
        )
        .expect("ins sp");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp-campinas', 'br-sp', 'municipality', 'Campinas', '3509502', ?1)
             ON CONFLICT DO NOTHING",
            [&now],
        )
        .expect("ins campinas");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp-campinas-ibgeb-3509502001', 'br-sp-campinas', 'neighborhood', 'Cambuí', '3509502001', ?1)
             ON CONFLICT DO NOTHING",
            [&now],
        )
        .expect("ins cambui");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp-campinas-ibgeb-3509502002', 'br-sp-campinas', 'neighborhood', 'Barão Geraldo', '3509502002', ?1)
             ON CONFLICT DO NOTHING",
            [&now],
        )
        .expect("ins barao");
        upsert_data_provenance(
            &conn,
            "br-sp-campinas",
            "B",
            "censo_suas_mds",
            "MDS",
            "connector_pending",
            None,
            0,
            None,
            None,
            "pending",
            &now,
        )
        .expect("prov campinas");

        (base, db)
    }
}
