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
pub mod contextual_point_layers;
pub mod contract_links;
pub mod cultural_maps;
pub mod datasus_sih_od;
pub mod facility_geo;
pub mod federal_senate;
pub mod fiscal_flow;
pub mod fnde_pnae;
pub mod hero_bank;
pub mod ibge;
pub mod ibge_biomes;
pub mod ibge_extras;
pub mod ibge_munic;
pub mod ibge_munic_sinisa_s2id;
pub mod ibge_neighborhood_geometries;
pub mod ibge_regic_risk_consortia;
pub mod ibge_sidra_housing_agro;
pub mod inep;
pub mod inep_education_indicators;
pub mod inep_teacher_management;
pub mod infodengue;
pub mod inss_aeat_work_accidents;
pub mod ipca;
pub mod ipea_inpe;
pub mod jurisdiction_meshes;
pub mod isp_rj_security;
pub mod mte_forced_labor_registry;
pub mod ombudsman_transparency;
pub mod oscs;
pub mod outcomes;
pub mod pncp;
pub mod procurement_pgfn_tcu;
pub mod qsa;
pub mod s2id_disasters;
pub mod sadipem_pvl;
pub mod salic_culture;
pub mod senappen_sisdepen;
pub mod siconfi;
pub mod sinisa_sanitation;
pub mod sipia;
pub mod srag_datasus;
pub mod state_audit_courts;
pub mod suas;
pub mod tse;

#[cfg(all(test, feature = "sqlite"))]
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

/// Shared helpers for Axis C municipal connectors (`ibge_munic`, `s2id_disasters`,
/// `sinisa_sanitation`, `salic_culture`, `isp_rj_security`).
pub(crate) mod axis_c_common {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    use capiba_core::cpf::normalize_pt_ascii;
    use capiba_store::error::StoreResult;
    use capiba_store::sql_db::{CivicSqlDb, SqlParam};

    use crate::common::csv::{digits_only, is_valid_zip_file};
    use crate::common::hash::sha256_file;
    use crate::common::http::{build_http_client, stream_download_to_cache};

    pub(crate) type MunLookupMaps = (HashMap<String, String>, HashMap<(String, String), String>);

    pub(crate) const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            unit = EXCLUDED.unit,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    pub(crate) const INDICATOR_UPSERT_NONPROVISIONAL_SQL: &str = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            unit = EXCLUDED.unit,
            source_url = EXCLUDED.source_url,
            is_provisional = 0,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    pub(crate) fn parse_ibge7_cell(raw: &str) -> Option<String> {
        let base = raw.trim().split('.').next().unwrap_or(raw);
        let d = digits_only(base);
        (d.len() == 7).then_some(d)
    }

    pub(crate) fn add_opt_f64(acc: &mut Option<f64>, val: Option<f64>) {
        if let Some(v) = val {
            *acc = Some(acc.unwrap_or(0.0) + v);
        }
    }

    pub(crate) fn load_mun_maps(db: &CivicSqlDb, uf_filter: Option<&str>) -> StoreResult<MunLookupMaps> {
        let norm_uf = uf_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase);
        let uf_parent = norm_uf.as_deref().map(|u| format!("br-{}", u.to_lowercase()));

        let rows = if let Some(ref pid) = uf_parent {
            db.query_rows(
                "SELECT id, name, ibge_code, parent_id
                 FROM territories
                 WHERE level = 'municipality' AND parent_id = ?1",
                &[SqlParam::from(pid)],
            )?
        } else {
            db.query_rows(
                "SELECT id, name, ibge_code, parent_id
                 FROM territories
                 WHERE level = 'municipality'",
                &[],
            )?
        };

        let mut by_ibge = HashMap::with_capacity(rows.len());
        let mut by_name_uf = HashMap::with_capacity(rows.len());
        for r in rows {
            let tid = r.get_string(0)?;
            let name = r.get_string(1)?;
            let ibge_opt = r.get_opt_string(2)?;
            let parent_id = r.get_opt_string(3)?.unwrap_or_default();
            if let Some(ibge) = ibge_opt
                && ibge.len() == 7
            {
                by_ibge.insert(ibge, tid.clone());
            }
            let uf = parent_id
                .strip_prefix("br-")
                .unwrap_or("")
                .to_ascii_uppercase();
            if uf.len() == 2 {
                by_name_uf.insert((normalize_pt_ascii(&name), uf), tid);
            }
        }
        Ok((by_ibge, by_name_uf))
    }

    pub(crate) async fn resolve_cached_or_download(
        cache_path: &Path,
        urls: &[&str],
        online: bool,
        timeout_secs: u64,
        validate_zip: bool,
    ) -> Result<Option<(PathBuf, String)>, String> {
        let cache_ok = if validate_zip {
            is_valid_zip_file(cache_path)
        } else {
            cache_path
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0)
        };
        if cache_ok {
            let sha = sha256_file(cache_path).map_err(|e| e.to_string())?;
            return Ok(Some((cache_path.to_path_buf(), sha)));
        }
        if !online {
            return Ok(None);
        }
        let client = build_http_client(timeout_secs).map_err(|e| e.to_string())?;
        let (_url, sha) = stream_download_to_cache(&client, urls, cache_path).await?;
        Ok(Some((cache_path.to_path_buf(), sha)))
    }
}
