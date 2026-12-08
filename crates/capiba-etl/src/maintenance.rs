//! Manutenção operacional e saneamento de verdade/segurança em bancos Capiba:
//! - `purge_synthetic`: remove dados sintéticos/piloto e reclassifica falsos positivos de omissão
//!   em `territory_data_provenance` dentro de transação atômica (sem tocar em `audit_ledger`);
//! - `migrate_identity`: isola todas as tabelas PII `citizen_*` em banco separado com permissão 0600
//!   e remove as tabelas `citizen_*` do banco público.

use std::path::Path;

#[cfg(feature = "sqlite")]
use capiba_store::db::open_identity_connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};

use crate::common::unscale_metric_x10000;
use crate::national::city_detail::{EnrichCityParams, enrich_municipality_full_detail_db};
use crate::national::orchestrator::{find_state_by_ibge_prefix, find_state_by_uf};

const SYNTHETIC_ORG_WHERE: &str = "
    id LIKE 'org-%-forum-cidadao'
    OR id IN (
        'org-rpa1-coque-cidadao',
        'org-rpa2-norte-vivo',
        'org-rpa3-morros-unidos',
        'org-rpa4-varzea-viva',
        'org-rpa5-afogados-ativo',
        'org-rpa6-ibura-em-rede',
        'org-rpa4-pendente-demo'
    )
";

const SYNTHETIC_CONTRACTS_WHERE: &str = "
    id LIKE 'ct-rec-%'
    OR source_name LIKE '%Referência Piloto%'
";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PurgeSyntheticReport {
    pub db_path: String,
    pub community_orgs_fk_cleared: usize,
    pub community_orgs_purged: usize,
    pub contract_facilities_purged: usize,
    pub public_contracts_fk_cleared: usize,
    pub public_contracts_purged: usize,
    pub territory_indicators_purged: usize,
    pub provenance_reclassified_measured_zero: usize,
    pub provenance_reclassified_inapplicable: usize,
    pub total_provenance_reclassified: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrateIdentityReport {
    pub public_db_path: String,
    pub identity_db_path: String,
    pub accounts_migrated: usize,
    pub sessions_migrated: usize,
    pub temporary_stays_migrated: usize,
    pub profile_updates_migrated: usize,
    pub tables_dropped: Vec<String>,
    pub remaining_citizen_tables_in_public_db: usize,
}

fn table_exists_db(db: &impl SqlExec, table: &str) -> StoreResult<bool> {
    let sql = if db.is_postgres() {
        "SELECT EXISTS(
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = current_schema() AND table_name = ?1
         )"
    } else {
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)"
    };
    let row = db
        .query_opt(sql, &[SqlParam::from(table)])?
        .ok_or_else(|| StoreError::BadRequest(String::from("Falha ao checar tabela.")))?;
    row.get_bool(0)
}

fn column_is_nullable_db(db: &impl SqlExec, table: &str, column: &str) -> StoreResult<bool> {
    if db.is_postgres() {
        let row = db.query_opt(
            "SELECT is_nullable
             FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = ?1 AND column_name = ?2",
            &[SqlParam::from(table), SqlParam::from(column)],
        )?;
        return Ok(row
            .and_then(|r| r.get_string(0).ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("YES")));
    }
    let pragma = format!("PRAGMA table_info({table})");
    let rows = db.query_rows(&pragma, &[])?;
    for r in rows {
        let name = r.get_string(1)?;
        if name == column {
            let notnull = r.get_i64(3)?;
            return Ok(notnull == 0);
        }
    }
    Ok(false)
}

#[cfg(all(unix, feature = "sqlite"))]
fn set_owner_only_permissions(path: &Path) -> StoreResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao aplicar permissão 0600 em {}: {e}",
            path.display()
        ))
    })
}

#[cfg(all(not(unix), feature = "sqlite"))]
fn set_owner_only_permissions(_path: &Path) -> StoreResult<()> {
    Ok(())
}

/// Remove organizações sintéticas, contratos piloto e indicadores sintéticos de Recife, e
/// reclassifica falsos positivos de `entity_omission_verified` em `territory_data_provenance`
/// dentro de uma transação atômica. Nunca altera `audit_ledger`.
#[cfg(feature = "sqlite")]
pub fn purge_synthetic(db_path: &Path) -> StoreResult<PurgeSyntheticReport> {
    if !db_path.exists() {
        return Err(StoreError::BadRequest(format!(
            "Banco SQLite não encontrado: {}",
            db_path.display()
        )));
    }
    let db = CivicSqlDb::open_sqlite(db_path)?;
    purge_synthetic_db(&db, &db_path.display().to_string())
}

/// Versão dual-SQL de [`purge_synthetic`] operando sobre [`CivicSqlDb`] (SQLite ou PostgreSQL).
pub fn purge_synthetic_db(db: &CivicSqlDb, db_label: &str) -> StoreResult<PurgeSyntheticReport> {
    db.init_schema()?;
    let s3star_org_nullable =
        column_is_nullable_db(db, "field_audits_s3star", "community_org_id")?;

    db.in_transaction(|tx| {
        let mut rep = PurgeSyntheticReport {
            db_path: String::from(db_label),
            ..Default::default()
        };

        // 1. Limpa referências operacionais a community_orgs sintéticas/piloto antes de removê-las
        let mut org_fk_cleared = 0_usize;
        let clear_targets_sql = format!(
            "UPDATE signal_authority_targets SET added_by_org_id = NULL
             WHERE added_by_org_id IN (SELECT id FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE})"
        );
        org_fk_cleared += tx.execute(&clear_targets_sql, &[])? as usize;

        let clear_corrob_sql = format!(
            "UPDATE signal_corroborations SET community_org_id = NULL
             WHERE community_org_id IN (SELECT id FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE})"
        );
        org_fk_cleared += tx.execute(&clear_corrob_sql, &[])? as usize;

        let clear_events_sql = format!(
            "UPDATE authority_events SET community_org_id = NULL
             WHERE community_org_id IN (SELECT id FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE})"
        );
        org_fk_cleared += tx.execute(&clear_events_sql, &[])? as usize;

        let clear_s3star_sql = if s3star_org_nullable {
            format!(
                "UPDATE field_audits_s3star SET community_org_id = NULL
                 WHERE community_org_id IN (SELECT id FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE})"
            )
        } else {
            format!(
                "DELETE FROM field_audits_s3star
                 WHERE community_org_id IN (SELECT id FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE})"
            )
        };
        org_fk_cleared += tx.execute(&clear_s3star_sql, &[])? as usize;
        rep.community_orgs_fk_cleared = org_fk_cleared;

        let del_orgs_sql = format!("DELETE FROM community_orgs WHERE {SYNTHETIC_ORG_WHERE}");
        rep.community_orgs_purged = tx.execute(&del_orgs_sql, &[])? as usize;

        // 2. Remove contratos piloto (ct-rec-% e Referência Piloto) e suas ligações em contract_facilities
        let del_cf_sql = format!(
            "DELETE FROM contract_facilities
             WHERE contract_id IN (SELECT id FROM public_contracts WHERE {SYNTHETIC_CONTRACTS_WHERE})"
        );
        rep.contract_facilities_purged = tx.execute(&del_cf_sql, &[])? as usize;

        let clear_s3star_contract_sql = format!(
            "UPDATE field_audits_s3star SET contract_id = NULL
             WHERE contract_id IN (SELECT id FROM public_contracts WHERE {SYNTHETIC_CONTRACTS_WHERE})"
        );
        rep.public_contracts_fk_cleared = tx.execute(&clear_s3star_contract_sql, &[])? as usize;

        let del_contracts_sql =
            format!("DELETE FROM public_contracts WHERE {SYNTHETIC_CONTRACTS_WHERE}");
        rep.public_contracts_purged = tx.execute(&del_contracts_sql, &[])? as usize;

        // 3. Remove indicadores piloto/sintéticos de Recife
        rep.territory_indicators_purged = tx.execute(
            "DELETE FROM territory_indicators
             WHERE metric_key IN (
                 'habitantes_por_ct',
                 'indice_cobertura_rede_protecao',
                 'oscs_por_100k_hab'
             )
               AND (
                   source_name LIKE '%Rede Recife%'
                   OR source_name LIKE '%Piloto%'
                   OR source_name LIKE '%Capiba ETL%'
               )",
            &[],
        )? as usize;

        // 4. Reclassifica falsos positivos históricos de entity_omission_verified
        rep.provenance_reclassified_measured_zero = tx.execute(
            "UPDATE territory_data_provenance
             SET status = 'measured_zero'
             WHERE status = 'entity_omission_verified'
               AND source_code IN (
                   'parliamentary_amendments',
                   'transferegov_emendas',
                   'mapa_oscs_ipea',
                   'ipea_oscs',
                   'cnes_datasus',
                   'censo_suas_mds',
                   'inep_censo_escolar',
                   'sipia_conselhos_tutelares',
                   'ibge_censo2022_detalhado',
                   'inep_ideb_snis_sim'
               )",
            &[],
        )? as usize;

        rep.provenance_reclassified_inapplicable = tx.execute(
            "UPDATE territory_data_provenance
             SET status = 'inapplicable'
             WHERE status = 'entity_omission_verified'
               AND (
                   (territory_id = 'br-df-brasilia' AND source_code IN ('siconfi_loa', 'siconfi'))
                   OR (source_code = 'rfb_qsa' AND records_count = 0)
               )",
            &[],
        )? as usize;

        rep.total_provenance_reclassified =
            rep.provenance_reclassified_measured_zero + rep.provenance_reclassified_inapplicable;

        Ok(rep)
    })
}

/// Migra todas as tabelas PII (`citizen_accounts`, `citizen_sessions`, `citizen_temporary_stays`,
/// `citizen_profile_updates`) de `<public_db>` para `<identity_db>`, aplica permissão `0600`
/// no arquivo de identidade e remove as tabelas `citizen_*` de `<public_db>` em transação atômica.
#[cfg(feature = "sqlite")]
pub fn migrate_identity(
    public_db_path: &Path,
    identity_db_path: &Path,
) -> StoreResult<MigrateIdentityReport> {
    if !public_db_path.exists() {
        return Err(StoreError::BadRequest(format!(
            "Banco público não encontrado: {}",
            public_db_path.display()
        )));
    }
    if public_db_path == identity_db_path {
        return Err(StoreError::BadRequest(String::from(
            "--db e --identity-db devem apontar para arquivos distintos.",
        )));
    }

    let id_conn = open_identity_connection(identity_db_path)?;
    capiba_store::db::init_identity_schema(&id_conn)?;
    set_owner_only_permissions(identity_db_path)?;
    let id_db = CivicSqlDb::from_sqlite_connection(id_conn);
    let pub_db = CivicSqlDb::open_sqlite(public_db_path)?;

    let rep = migrate_identity_db(
        &pub_db,
        &id_db,
        &public_db_path.display().to_string(),
        &identity_db_path.display().to_string(),
    )?;
    set_owner_only_permissions(identity_db_path)?;
    Ok(rep)
}

/// Versão dual-SQL de [`migrate_identity`] operando sobre [`CivicSqlDb`] (SQLite e/ou PostgreSQL).
pub fn migrate_identity_db(
    pub_db: &CivicSqlDb,
    id_db: &CivicSqlDb,
    pub_label: &str,
    id_label: &str,
) -> StoreResult<MigrateIdentityReport> {
    let has_accounts = table_exists_db(pub_db, "citizen_accounts")?;
    let has_sessions = table_exists_db(pub_db, "citizen_sessions")?;
    let has_stays = table_exists_db(pub_db, "citizen_temporary_stays")?;
    let has_updates = table_exists_db(pub_db, "citizen_profile_updates")?;

    let mut rep = MigrateIdentityReport {
        public_db_path: String::from(pub_label),
        identity_db_path: String::from(id_label),
        ..Default::default()
    };

    let account_rows = if has_accounts {
        pub_db.query_rows(
            "SELECT id, cpf_hash, cpf_masked, display_name, password_hash, housing_status,
                    cep, address_neighborhood, address_city, address_state, address_hash,
                    reference_facility_id, home_territory_id, home_rpa_id, created_at, updated_at
             FROM citizen_accounts",
            &[],
        )?
    } else {
        Vec::new()
    };
    let session_rows = if has_sessions {
        pub_db.query_rows(
            "SELECT token_hash, account_id, created_at, expires_at FROM citizen_sessions",
            &[],
        )?
    } else {
        Vec::new()
    };
    let stay_rows = if has_stays {
        pub_db.query_rows(
            "SELECT id, account_id, territory_id, rpa_id, stay_reason, cep,
                    starts_at, expires_at, active, created_at
             FROM citizen_temporary_stays",
            &[],
        )?
    } else {
        Vec::new()
    };
    let update_rows = if has_updates {
        pub_db.query_rows(
            "SELECT id, account_id, changed_fields_json, created_at FROM citizen_profile_updates",
            &[],
        )?
    } else {
        Vec::new()
    };

    id_db.in_transaction(|id_tx| {
        for r in &account_rows {
            let changed = id_tx.execute(
                "INSERT INTO citizen_accounts (
                    id, cpf_hash, cpf_masked, display_name, password_hash, housing_status,
                    cep, address_neighborhood, address_city, address_state, address_hash,
                    reference_facility_id, home_territory_id, home_rpa_id, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(r.get_string(0)?),
                    SqlParam::from(r.get_string(1)?),
                    SqlParam::from(r.get_string(2)?),
                    SqlParam::from(r.get_string(3)?),
                    SqlParam::from(r.get_string(4)?),
                    SqlParam::from(r.get_string(5)?),
                    SqlParam::from(r.get_opt_string(6)?),
                    SqlParam::from(r.get_string(7)?),
                    SqlParam::from(r.get_string(8)?),
                    SqlParam::from(r.get_string(9)?),
                    SqlParam::from(r.get_opt_string(10)?),
                    SqlParam::from(r.get_opt_string(11)?),
                    SqlParam::from(r.get_string(12)?),
                    SqlParam::from(r.get_opt_string(13)?),
                    SqlParam::from(r.get_string(14)?),
                    SqlParam::from(r.get_string(15)?),
                ],
            )?;
            rep.accounts_migrated += changed as usize;
        }

        for r in &session_rows {
            let changed = id_tx.execute(
                "INSERT INTO citizen_sessions (token_hash, account_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(r.get_string(0)?),
                    SqlParam::from(r.get_string(1)?),
                    SqlParam::from(r.get_string(2)?),
                    SqlParam::from(r.get_string(3)?),
                ],
            )?;
            rep.sessions_migrated += changed as usize;
        }

        for r in &stay_rows {
            let changed = id_tx.execute(
                "INSERT INTO citizen_temporary_stays (
                    id, account_id, territory_id, rpa_id, stay_reason, cep,
                    starts_at, expires_at, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(r.get_string(0)?),
                    SqlParam::from(r.get_string(1)?),
                    SqlParam::from(r.get_string(2)?),
                    SqlParam::from(r.get_opt_string(3)?),
                    SqlParam::from(r.get_string(4)?),
                    SqlParam::from(r.get_opt_string(5)?),
                    SqlParam::from(r.get_string(6)?),
                    SqlParam::from(r.get_string(7)?),
                    SqlParam::from(r.get_i64(8)?),
                    SqlParam::from(r.get_string(9)?),
                ],
            )?;
            rep.temporary_stays_migrated += changed as usize;
        }

        for r in &update_rows {
            let changed = id_tx.execute(
                "INSERT INTO citizen_profile_updates (id, account_id, changed_fields_json, created_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(r.get_string(0)?),
                    SqlParam::from(r.get_string(1)?),
                    SqlParam::from(r.get_string(2)?),
                    SqlParam::from(r.get_string(3)?),
                ],
            )?;
            rep.profile_updates_migrated += changed as usize;
        }

        Ok(())
    })?;

    let _ = id_db.checkpoint_wal();

    // Remove as tabelas PII do banco público dentro de transação atômica
    pub_db.in_transaction(|pub_tx| {
        for (present, tbl) in [
            (has_updates, "citizen_profile_updates"),
            (has_stays, "citizen_temporary_stays"),
            (has_sessions, "citizen_sessions"),
            (has_accounts, "citizen_accounts"),
        ] {
            if present {
                let safe_tbl = capiba_store::db::validate_sql_identifier(tbl)?;
                pub_tx.execute(&format!("DROP TABLE IF EXISTS {safe_tbl}"), &[])?;
                rep.tables_dropped.push(String::from(safe_tbl));
            }
        }
        Ok(())
    })?;

    let remaining_sql = if pub_db.is_postgres() {
        "SELECT COUNT(*) FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_name LIKE 'citizen_%'"
    } else {
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'citizen_%'"
    };
    let remaining: i64 = pub_db
        .query_opt(remaining_sql, &[])?
        .ok_or_else(|| StoreError::BadRequest(String::from("Falha ao contar tabelas citizen_.")))?
        .get_i64(0)?;
    rep.remaining_citizen_tables_in_public_db = remaining as usize;

    Ok(rep)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfflineMunicipalityCandidate {
    pub territory_id: String,
    pub ibge_code: String,
    pub name: String,
    pub uf: String,
    pub offline_sources_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReEnrichOfflineReport {
    pub db_path: String,
    pub static_dir: String,
    pub dry_run: bool,
    pub online: bool,
    pub matching_municipalities_count: usize,
    pub limit_applied: Option<usize>,
    pub municipalities_processed: usize,
    pub municipalities_succeeded: usize,
    pub municipalities_failed: usize,
    pub sample_municipalities: Vec<OfflineMunicipalityCandidate>,
    pub errors: Vec<String>,
}

struct OfflineMunTarget {
    cand: OfflineMunicipalityCandidate,
    lat: Option<f64>,
    lon: Option<f64>,
    population: f64,
    households: f64,
}

/// Identifica municípios cuja proveniência contém `detail LIKE 'Modo offline%'` em
/// `territory_data_provenance` e reexecuta o enriquecimento completo (`enrich_municipality_full_detail`).
///
/// Quando `dry_run == true`, garante `init_schema` e retorna a contagem e lista amostral em JSON
/// sem modificar dados nem consultar APIs externas.
#[cfg(feature = "sqlite")]
pub async fn re_enrich_offline(
    db_path: &Path,
    static_dir: &Path,
    limit: Option<usize>,
    online: bool,
    dry_run: bool,
) -> StoreResult<ReEnrichOfflineReport> {
    if !db_path.exists() {
        return Err(StoreError::BadRequest(format!(
            "Banco SQLite não encontrado: {}",
            db_path.display()
        )));
    }
    let db = CivicSqlDb::open_sqlite(db_path)?;
    re_enrich_offline_db(
        &db,
        &db_path.display().to_string(),
        static_dir,
        limit,
        online,
        dry_run,
    )
    .await
}

/// Versão dual-SQL de [`re_enrich_offline`] operando sobre [`CivicSqlDb`].
pub async fn re_enrich_offline_db(
    db: &CivicSqlDb,
    db_label: &str,
    static_dir: &Path,
    limit: Option<usize>,
    online: bool,
    dry_run: bool,
) -> StoreResult<ReEnrichOfflineReport> {
    db.init_schema()?;

    let targets: Vec<OfflineMunTarget> = {
        let rows = db.query_rows(
            "SELECT t.id,
                    COALESCE(t.ibge_code, ''),
                    t.name,
                    COALESCE(t.parent_id, ''),
                    t.centroid_lat,
                    t.centroid_lon,
                    COUNT(DISTINCT p.source_code) AS offline_sources
             FROM territories t
             JOIN territory_data_provenance p ON p.territory_id = t.id
             WHERE t.level = 'municipality'
               AND p.detail LIKE 'Modo offline%'
             GROUP BY t.id, t.ibge_code, t.name, t.parent_id, t.centroid_lat, t.centroid_lon
             ORDER BY offline_sources DESC, t.id ASC",
            &[],
        )?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let tid = row.get_string(0)?;
            let ibge_code = row.get_string(1)?;
            let name = row.get_string(2)?;
            let parent_id = row.get_string(3)?;
            let lat = row.get_opt_f64(4)?;
            let lon = row.get_opt_f64(5)?;
            let offline_cnt = row.get_i64(6)?;

            let uf = parent_id
                .strip_prefix("br-")
                .filter(|s| s.len() == 2)
                .map(str::to_uppercase)
                .or_else(|| find_state_by_ibge_prefix(&ibge_code).map(|s| s.uf.to_owned()))
                .unwrap_or_else(|| String::from("BR"));

            let pop = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'populacao_total'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(&tid)],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .map(unscale_metric_x10000)
                .filter(|&v| v > 0.0)
                .unwrap_or(50_000.0);
            let dom = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'domicilios_ocupados'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(&tid)],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .map(unscale_metric_x10000)
                .filter(|&v| v > 0.0)
                .unwrap_or_else(|| (pop / 2.85).round());

            out.push(OfflineMunTarget {
                cand: OfflineMunicipalityCandidate {
                    territory_id: tid,
                    ibge_code,
                    name,
                    uf,
                    offline_sources_count: offline_cnt.max(0) as usize,
                },
                lat,
                lon,
                population: pop,
                households: dom,
            });
        }
        out
    };

    let total_matching = targets.len();
    let max_items = limit.unwrap_or(total_matching).min(total_matching);
    let selected = &targets[..max_items];
    let sample_limit = 20_usize.min(selected.len());

    let mut report = ReEnrichOfflineReport {
        db_path: String::from(db_label),
        static_dir: static_dir.display().to_string(),
        dry_run,
        online,
        matching_municipalities_count: total_matching,
        limit_applied: limit,
        municipalities_processed: 0,
        municipalities_succeeded: 0,
        municipalities_failed: 0,
        sample_municipalities: selected[..sample_limit]
            .iter()
            .map(|t| t.cand.clone())
            .collect(),
        errors: Vec::new(),
    };

    if dry_run {
        return Ok(report);
    }

    for target in selected {
        report.municipalities_processed += 1;
        let Some(st) = find_state_by_uf(&target.cand.uf)
            .or_else(|| find_state_by_ibge_prefix(&target.cand.ibge_code))
        else {
            report.municipalities_failed += 1;
            report.errors.push(format!(
                "{}: UF desconhecida ('{}' / IBGE '{}')",
                target.cand.territory_id, target.cand.uf, target.cand.ibge_code
            ));
            continue;
        };
        if target.cand.ibge_code.len() != 7 {
            report.municipalities_failed += 1;
            report.errors.push(format!(
                "{}: código IBGE inválido '{}'",
                target.cand.territory_id, target.cand.ibge_code
            ));
            continue;
        }

        let params_in = EnrichCityParams {
            mun_tid: &target.cand.territory_id,
            ibge_code: &target.cand.ibge_code,
            city_name: &target.cand.name,
            st,
            center_lat: target.lat.unwrap_or(st.lat),
            center_lon: target.lon.unwrap_or(st.lon),
            population: target.population,
            households: target.households,
            online,
            static_dir,
            preloaded_divisions: None,
        };

        match enrich_municipality_full_detail_db(db, &params_in).await {
            Ok(_) => {
                report.municipalities_succeeded += 1;
            }
            Err(err) => {
                report.municipalities_failed += 1;
                report
                    .errors
                    .push(format!("{}: {err}", target.cand.territory_id));
            }
        }
    }

    Ok(report)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DedupeIndicatorsReport {
    pub db_path: String,
    pub dry_run: bool,
    pub duplicate_groups: usize,
    pub duplicate_rows_found: usize,
    pub rows_deleted: usize,
    pub sample_keys: Vec<String>,
}

fn indicator_source_priority(source_name: &str, unit: &str) -> u8 {
    let is_canonical_source = source_name == "IBGE Censo Demográfico 2022 (API Oficial)"
        || source_name == "IBGE Contas Municipais — PIB per capita 2021 (Oficial)"
        || (!source_name.contains("Tabela 6805")
            && !source_name.contains("Tabela 9543")
            && !source_name.contains("Tabela 4714"));
    let unit_score = if unit == "%" { 2 } else if unit == "pct" { 0 } else { 1 };
    let src_score = if is_canonical_source { 10 } else { 0 };
    src_score + unit_score
}

/// Remove duplicatas semânticas em `territory_indicators` por `(territory_id, metric_key, reference_year)`,
/// preservando o registro canônico mais recente (`API Oficial` > aliases legados, depois `updated_at` / `id`).
pub fn dedupe_indicators_db(
    db: &CivicSqlDb,
    db_label: &str,
    dry_run: bool,
) -> StoreResult<DedupeIndicatorsReport> {
    use std::collections::HashMap;

    db.init_schema()?;
    let rows = db.query_rows(
        "SELECT id, territory_id, metric_key, reference_year, unit, source_name, updated_at
         FROM territory_indicators
         ORDER BY territory_id ASC, metric_key ASC, reference_year ASC, id ASC",
        &[],
    )?;

    #[derive(Clone)]
    struct IndRow {
        id: i64,
        unit: String,
        source_name: String,
        updated_at: String,
    }

    let mut groups: HashMap<(String, String, i64), Vec<IndRow>> = HashMap::new();
    for r in rows {
        let id = r.get_i64(0)?;
        let tid = r.get_string(1)?;
        let key = r.get_string(2)?;
        let year = r.get_i64(3)?;
        let unit = r.get_string(4)?;
        let source_name = r.get_string(5)?;
        let updated_at = r.get_string(6)?;
        groups
            .entry((tid, key, year))
            .or_default()
            .push(IndRow {
                id,
                unit,
                source_name,
                updated_at,
            });
    }

    let mut to_delete: Vec<i64> = Vec::new();
    let mut duplicate_groups = 0_usize;
    let mut sample_keys: Vec<String> = Vec::new();

    for ((tid, key, year), mut list) in groups {
        if list.len() <= 1 {
            continue;
        }
        duplicate_groups += 1;
        if sample_keys.len() < 12 {
            sample_keys.push(format!("{tid}|{key}|{year} (x{})", list.len()));
        }
        list.sort_by(|a, b| {
            indicator_source_priority(&b.source_name, &b.unit)
                .cmp(&indicator_source_priority(&a.source_name, &a.unit))
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| b.id.cmp(&a.id))
        });
        for dup in list.into_iter().skip(1) {
            to_delete.push(dup.id);
        }
    }

    let duplicate_rows_found = to_delete.len();
    let mut rows_deleted = 0_usize;
    if !dry_run && !to_delete.is_empty() {
        db.in_transaction(|tx| {
            for chunk in to_delete.chunks(200) {
                let placeholders: Vec<String> =
                    (1..=chunk.len()).map(|i| format!("?{i}")).collect();
                let sql = format!(
                    "DELETE FROM territory_indicators WHERE id IN ({})",
                    placeholders.join(", ")
                );
                let params: Vec<SqlParam> = chunk.iter().copied().map(SqlParam::Int).collect();
                tx.execute(&sql, &params)?;
                rows_deleted += chunk.len();
            }
            Ok(())
        })?;
    }

    Ok(DedupeIndicatorsReport {
        db_path: db_label.to_owned(),
        dry_run,
        duplicate_groups,
        duplicate_rows_found,
        rows_deleted,
        sample_keys,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use capiba_store::db::open_connection;
    use capiba_store::ledger_repo::{append_event, utc_now_iso, verify_chain};
    use capiba_store::territory_repo::upsert_data_provenance;

    use super::*;

    const LEGACY_CITIZEN_TABLES_SQL: &str = r#"
        CREATE TABLE IF NOT EXISTS citizen_accounts (
            id TEXT PRIMARY KEY,
            cpf_hash TEXT NOT NULL UNIQUE,
            cpf_masked TEXT NOT NULL,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            housing_status TEXT NOT NULL DEFAULT 'fixed_residence',
            cep TEXT,
            address_neighborhood TEXT NOT NULL,
            address_city TEXT NOT NULL DEFAULT 'Recife',
            address_state TEXT NOT NULL DEFAULT 'PE',
            address_hash TEXT,
            reference_facility_id TEXT,
            home_territory_id TEXT NOT NULL,
            home_rpa_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS citizen_sessions (
            token_hash TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS citizen_temporary_stays (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
            territory_id TEXT NOT NULL,
            rpa_id TEXT,
            stay_reason TEXT NOT NULL,
            cep TEXT,
            starts_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS citizen_profile_updates (
            id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
            changed_fields_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    "#;

    #[test]
    fn purge_synthetic_removes_pilots_clears_fks_reclassifies_and_preserves_ledger() {
        let tmp = std::env::temp_dir().join(format!("capiba-purge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");
        let db = tmp.join("public.db");
        let stat = tmp.join("static");

        crate::run_offline_fixture(&db, &stat).expect("seed offline fixture");

        let mut conn = open_connection(&db).expect("open db");
        let now = utc_now_iso();

        // Adiciona territórios DF e SP, fórum sintético, OSC real pending, contrato real,
        // referências FK operacionais e falsos positivos em territory_data_provenance.
        {
            let tx = conn.transaction().expect("tx setup");
            tx.execute(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-df', 'br', 'state', 'Distrito Federal', '53', ?1),
                        ('br-df-brasilia', 'br-df', 'municipality', 'Brasília', '5300108', ?1),
                        ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
                        ('br-sp-sao-paulo', 'br-sp', 'municipality', 'São Paulo', '3550308', ?1)",
                [&now],
            )
            .expect("insert extra territories");

            tx.execute(
                "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, contact_public_json, created_at)
                 VALUES ('org-sp-sao-paulo-forum-cidadao', 'Fórum Sintético SP', 'br-sp-sao-paulo', 'forum_comunitario', 'verified', '{}', ?1),
                        ('org-ipea-09252272000153', 'OSC Real IPEA Boa Vista', 'br-pe-recife', 'osc_ipea', 'pending', '{}', ?1)",
                [&now],
            )
            .expect("insert orgs");

            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id,
                    policy_domain_code, object_summary, initial_value_cents, amendments_value_cents,
                    paid_value_cents, start_date, end_date, status, source_name, source_url, updated_at
                 ) VALUES (
                    'pncp-ct-real-1', 'CT-REAL-01', 'contr-merenda-nordeste', 'sec-educ-recife',
                    'br-pe-recife', 'educacao', 'Contrato real PNCP', 100000, 0, 50000,
                    '2025-01-01', '2026-01-01', 'active', 'PNCP Oficial', 'https://pncp.gov.br', ?1
                 )",
                [&now],
            )
            .expect("insert real contract");

            // Referências operacionais FK para uma org piloto e um contrato piloto
            tx.execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, current_escalation_stage, severity,
                    summary, reporter_pseudonym_hash, trust_tier, algedonic_score_x100, created_at, updated_at
                 ) VALUES (
                    'sig-purge-1', 'CAP-PURGE-1', 'br-pe-recife-rpa1', NULL, 'educacao',
                    'service_or_infrastructure_gap', 'municipal', 'sec-educ-recife', 1, 4,
                    'Sinal de teste operacional', 'hash_rep_1', 'corroborated', 1000, ?1, ?1
                 )",
                [&now],
            )
            .expect("insert signal");

            tx.execute(
                "INSERT INTO signal_authority_targets (
                    id, signal_id, authority_unit_id, raci_role, activation_stage,
                    assignment_origin, added_by_org_id, justification, status, created_at, updated_at
                 ) VALUES (
                    'sat-purge-1', 'sig-purge-1', 'sec-educ-recife', 'articulator_requester', 1,
                    'community_org_addition', 'org-rpa1-coque-cidadao', 'teste', 'active', ?1, ?1
                 )",
                [&now],
            )
            .expect("insert sat");

            tx.execute(
                "INSERT INTO signal_corroborations (
                    signal_id, corroborator_type, corroborator_ref_hash, community_org_id, note, created_at
                 ) VALUES (
                    'sig-purge-1', 'community_org', 'corrob-hash-1', 'org-rpa1-coque-cidadao', 'ok', ?1
                 )",
                [&now],
            )
            .expect("insert corrob");

            tx.execute(
                "INSERT INTO authority_events (
                    id, signal_id, authority_unit_id, community_org_id, event_kind,
                    stage, summary, verified_by_authority, created_at
                 ) VALUES (
                    'ev-purge-1', 'sig-purge-1', 'sec-educ-recife', 'org-rpa1-coque-cidadao',
                    'response_contested_by_community', 1, 'contestação', 0, ?1
                 )",
                [&now],
            )
            .expect("insert auth event");

            tx.execute(
                "INSERT INTO field_audits_s3star (
                    id, contract_id, facility_id, territory_id, community_org_id,
                    finding_status, summary, created_at
                 ) VALUES (
                    's3-purge-1', 'ct-rec-edu-merenda-2025', NULL, 'br-pe-recife',
                    'org-rpa1-coque-cidadao', 'regular_verified', 'vistoria', ?1
                 )",
                [&now],
            )
            .expect("insert s3star");

            // Falsos positivos em territory_data_provenance + omissões legítimas preservadas
            for (tid, axis, src, status) in [
                ("br-pe-recife", "A", "parliamentary_amendments", "entity_omission_verified"),
                ("br-sp-sao-paulo", "A", "transferegov_emendas", "entity_omission_verified"),
                ("br-df-brasilia", "A", "siconfi_loa", "entity_omission_verified"),
                ("br-pe-recife", "A", "rfb_qsa", "entity_omission_verified"),
                ("br-pe-recife", "B", "mapa_oscs_ipea", "entity_omission_verified"),
                ("br-sp-sao-paulo", "B", "ipea_oscs", "entity_omission_verified"),
                ("br-sp-sao-paulo", "A", "siconfi_loa", "entity_omission_verified"),
                ("br-sp-sao-paulo", "A", "pncp_contracts", "entity_omission_verified"),
            ] {
                upsert_data_provenance(
                    &tx,
                    tid,
                    axis,
                    src,
                    "Fonte teste",
                    status,
                    Some(2024),
                    0,
                    Some("https://dados.gov.br"),
                    Some("abc"),
                    "teste",
                    &now,
                )
                .expect("upsert prov");
            }

            append_event(
                &tx,
                "test_marker",
                "sig-purge-1",
                &serde_json::json!({"ok": true}),
                Some(&now),
            )
            .expect("append ledger");

            tx.commit().expect("commit setup");
        }

        let ledger_before: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("ledger before");

        let rep = purge_synthetic(&db).expect("purge synthetic");
        assert_eq!(rep.community_orgs_purged, 8); // 7 Recife pilot + 1 org-sp-sao-paulo-forum-cidadao
        assert_eq!(rep.public_contracts_purged, 5); // all 5 Referência Piloto / ct-rec-* contracts
        assert!(rep.contract_facilities_purged > 0);
        assert_eq!(rep.territory_indicators_purged, 21); // 3 metrics * (1 mun + 6 RPAs)
        assert_eq!(rep.provenance_reclassified_measured_zero, 4);
        assert_eq!(rep.provenance_reclassified_inapplicable, 2);
        assert_eq!(rep.total_provenance_reclassified, 6);

        // OSC real e contrato real preservados
        let remaining_real_orgs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM community_orgs WHERE id = 'org-ipea-09252272000153'",
                [],
                |r| r.get(0),
            )
            .expect("real org");
        assert_eq!(remaining_real_orgs, 1);

        let remaining_real_ct: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM public_contracts WHERE id = 'pncp-ct-real-1'",
                [],
                |r| r.get(0),
            )
            .expect("real contract");
        assert_eq!(remaining_real_ct, 1);

        // Referência operacional FK em signal_authority_targets foi nulificada sem apagar a linha
        let nulled_sat: Option<String> = conn
            .query_row(
                "SELECT added_by_org_id FROM signal_authority_targets WHERE id = 'sat-purge-1'",
                [],
                |r| r.get(0),
            )
            .expect("sat");
        assert!(nulled_sat.is_none());

        // Reclassificações corretas e omissões legítimas preservadas
        let df_siconfi: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-df-brasilia' AND source_code = 'siconfi_loa'",
                [],
                |r| r.get(0),
            )
            .expect("df siconfi");
        assert_eq!(df_siconfi, "inapplicable");

        let rec_qsa: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'rfb_qsa'",
                [],
                |r| r.get(0),
            )
            .expect("recife qsa");
        assert_eq!(rec_qsa, "inapplicable");

        let rec_emendas: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'parliamentary_amendments'",
                [],
                |r| r.get(0),
            )
            .expect("recife emendas");
        assert_eq!(rec_emendas, "measured_zero");

        let sp_siconfi: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-sao-paulo' AND source_code = 'siconfi_loa'",
                [],
                |r| r.get(0),
            )
            .expect("sp siconfi");
        assert_eq!(sp_siconfi, "entity_omission_verified");

        let sp_pncp: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-sao-paulo' AND source_code = 'pncp_contracts'",
                [],
                |r| r.get(0),
            )
            .expect("sp pncp");
        assert_eq!(sp_pncp, "entity_omission_verified");

        // audit_ledger jamais foi tocado e mantém cadeia válida
        let ledger_after: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("ledger after");
        assert_eq!(ledger_after, ledger_before);
        let chain = verify_chain(&conn).expect("verify ledger");
        assert!(chain.valid);

        // Idempotente na segunda execução
        let rep2 = purge_synthetic(&db).expect("purge idempotent");
        assert_eq!(rep2.community_orgs_purged, 0);
        assert_eq!(rep2.public_contracts_purged, 0);
        assert_eq!(rep2.territory_indicators_purged, 0);
        assert_eq!(rep2.total_provenance_reclassified, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn migrate_identity_isolates_pii_sets_0600_and_drops_public_tables() {
        let tmp = std::env::temp_dir().join(format!("capiba-migrate-id-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");
        let pub_db = tmp.join("public.db");
        let id_db = tmp.join("identity.db");

        // Cria banco público com tabelas citizen_* (schema legado) e 1 registro em cada tabela
        {
            let pub_conn = open_connection(&pub_db).expect("open pub");
            pub_conn
                .execute_batch(LEGACY_CITIZEN_TABLES_SQL)
                .expect("create citizen tables");
            pub_conn
                .execute(
                    "INSERT INTO citizen_accounts (
                        id, cpf_hash, cpf_masked, display_name, password_hash, housing_status,
                        cep, address_neighborhood, address_city, address_state, address_hash,
                        reference_facility_id, home_territory_id, home_rpa_id, created_at, updated_at
                     ) VALUES (
                        'acc-1', 'cpf_h_1', '***.111.222-**', 'Maria Teste', 'pw_h', 'fixed_residence',
                        '50050-000', 'Boa Vista', 'Recife', 'PE', 'addr_h',
                        NULL, 'br-pe-recife-boa-vista', 'br-pe-recife-rpa1',
                        '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
                     )",
                    [],
                )
                .expect("insert acc");
            pub_conn
                .execute(
                    "INSERT INTO citizen_sessions (token_hash, account_id, created_at, expires_at)
                     VALUES ('tok-h-1', 'acc-1', '2026-01-01T00:00:00Z', '2026-01-15T00:00:00Z')",
                    [],
                )
                .expect("insert sess");
            pub_conn
                .execute(
                    "INSERT INTO citizen_temporary_stays (
                        id, account_id, territory_id, rpa_id, stay_reason, cep,
                        starts_at, expires_at, active, created_at
                     ) VALUES (
                        'stay-1', 'acc-1', 'br-sp-sao-paulo', NULL, 'work_or_study', '01001-000',
                        '2026-01-02T00:00:00Z', '2026-02-02T00:00:00Z', 1, '2026-01-02T00:00:00Z'
                     )",
                    [],
                )
                .expect("insert stay");
            pub_conn
                .execute(
                    "INSERT INTO citizen_profile_updates (id, account_id, changed_fields_json, created_at)
                     VALUES ('upd-1', 'acc-1', '[\"display_name\"]', '2026-01-03T00:00:00Z')",
                    [],
                )
                .expect("insert upd");
        }

        let rep = migrate_identity(&pub_db, &id_db).expect("migrate identity");
        assert_eq!(rep.accounts_migrated, 1);
        assert_eq!(rep.sessions_migrated, 1);
        assert_eq!(rep.temporary_stays_migrated, 1);
        assert_eq!(rep.profile_updates_migrated, 1);
        assert_eq!(rep.tables_dropped.len(), 4);
        assert_eq!(rep.remaining_citizen_tables_in_public_db, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&id_db)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let id_conn = open_connection(&id_db).expect("open id db");
        let acc_name: String = id_conn
            .query_row(
                "SELECT display_name FROM citizen_accounts WHERE id = 'acc-1'",
                [],
                |r| r.get(0),
            )
            .expect("query migrated account");
        assert_eq!(acc_name, "Maria Teste");

        let sess_cnt: i64 = id_conn
            .query_row("SELECT COUNT(*) FROM citizen_sessions", [], |r| r.get(0))
            .expect("sess cnt");
        assert_eq!(sess_cnt, 1);

        let stays_cnt: i64 = id_conn
            .query_row("SELECT COUNT(*) FROM citizen_temporary_stays", [], |r| r.get(0))
            .expect("stays cnt");
        assert_eq!(stays_cnt, 1);

        let upd_cnt: i64 = id_conn
            .query_row("SELECT COUNT(*) FROM citizen_profile_updates", [], |r| r.get(0))
            .expect("upd cnt");
        assert_eq!(upd_cnt, 1);

        // Idempotente na segunda execução
        let rep2 = migrate_identity(&pub_db, &id_db).expect("migrate idempotent");
        assert_eq!(rep2.accounts_migrated, 0);
        assert!(rep2.tables_dropped.is_empty());
        assert_eq!(rep2.remaining_citizen_tables_in_public_db, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn re_enrich_offline_dry_run_initializes_schema_and_lists_matching_municipalities() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-re-enrich-dry-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");
        let db = tmp.join("public.db");
        let stat = tmp.join("static");

        crate::run_offline_fixture(&db, &stat).expect("seed offline fixture");

        let conn = open_connection(&db).expect("open db");
        let now = utc_now_iso();
        conn.execute(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
                    ('br-sp-campinas', 'br-sp', 'municipality', 'Campinas', '3509502', ?1),
                    ('br-ba', 'br', 'state', 'Bahia', '29', ?1),
                    ('br-ba-salvador', 'br-ba', 'municipality', 'Salvador', '2927408', ?1)",
            [&now],
        )
        .expect("insert municipalities");

        // Campinas com proveniência "Modo offline..." (deve ser encontrada)
        upsert_data_provenance(
            &conn,
            "br-sp-campinas",
            "A",
            "pncp_contracts",
            "PNCP",
            "source_unavailable",
            None,
            0,
            None,
            None,
            "Modo offline ou sem conexão com PNCP.",
            &now,
        )
        .expect("campinas prov 1");
        upsert_data_provenance(
            &conn,
            "br-sp-campinas",
            "C",
            "ibge_censo2022_detalhado",
            "IBGE 9514",
            "source_unavailable",
            None,
            0,
            None,
            None,
            "Modo offline sem consulta IBGE.",
            &now,
        )
        .expect("campinas prov 2");

        // Salvador já ingerida (não deve entrar no filtro)
        upsert_data_provenance(
            &conn,
            "br-ba-salvador",
            "A",
            "pncp_contracts",
            "PNCP",
            "ingested",
            Some(2025),
            12,
            Some("https://pncp.gov.br"),
            Some("abc"),
            "12 contratos públicos reais ingeridos.",
            &now,
        )
        .expect("salvador prov");
        drop(conn);

        let rep = re_enrich_offline(&db, &stat, Some(5), false, true)
            .await
            .expect("dry-run re-enrich");

        assert!(rep.dry_run);
        assert_eq!(rep.matching_municipalities_count, 1);
        assert_eq!(rep.limit_applied, Some(5));
        assert_eq!(rep.municipalities_processed, 0);
        assert_eq!(rep.sample_municipalities.len(), 1);
        assert_eq!(rep.sample_municipalities[0].territory_id, "br-sp-campinas");
        assert_eq!(rep.sample_municipalities[0].ibge_code, "3509502");
        assert_eq!(rep.sample_municipalities[0].uf, "SP");
        assert_eq!(rep.sample_municipalities[0].offline_sources_count, 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dedupe_indicators_keeps_canonical_and_supports_dry_run() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators
                 (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES
                 ('br-pe-recife', 'saneamento_adequado_pct', 710000, 'pct', 2022, 'IBGE Censo Demográfico 2022 — Saneamento (Tabela 6805)', '2026-01-01T00:00:00Z'),
                 ('br-pe-recife', 'saneamento_adequado_pct', 712500, '%', 2022, 'IBGE Censo Demográfico 2022 (API Oficial)', '2026-01-02T00:00:00Z'),
                 ('br-pe-recife', 'pib_per_capita_brl', 350000000, 'BRL', 2021, 'IBGE Contas Municipais — PIB 2021 (Tabela 5938)', '2026-01-01T00:00:00Z'),
                 ('br-pe-recife', 'pib_per_capita_brl', 351230000, 'BRL', 2021, 'IBGE Contas Municipais — PIB per capita 2021 (Oficial)', '2026-01-02T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let dry = dedupe_indicators_db(&db, ":memory:", true).expect("dry");
        assert!(dry.dry_run);
        assert_eq!(dry.duplicate_groups, 2);
        assert_eq!(dry.duplicate_rows_found, 2);
        assert_eq!(dry.rows_deleted, 0);

        let rep = dedupe_indicators_db(&db, ":memory:", false).expect("apply");
        assert!(!rep.dry_run);
        assert_eq!(rep.duplicate_groups, 2);
        assert_eq!(rep.rows_deleted, 2);

        let kept = db
            .query_rows(
                "SELECT metric_key, source_name FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' ORDER BY metric_key ASC",
                &[],
            )
            .expect("query");
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].get_string(0).unwrap(), "pib_per_capita_brl");
        assert_eq!(
            kept[0].get_string(1).unwrap(),
            "IBGE Contas Municipais — PIB per capita 2021 (Oficial)"
        );
        assert_eq!(kept[1].get_string(0).unwrap(), "saneamento_adequado_pct");
        assert_eq!(
            kept[1].get_string(1).unwrap(),
            "IBGE Censo Demográfico 2022 (API Oficial)"
        );
    }
}
