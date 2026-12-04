#![forbid(unsafe_code)]

//! Implementação PostgreSQL MVCC (via `deadpool-postgres` / `tokio-postgres`) das portas
//! hexagonais [`CivicOltpStore`] e [`IdentityVaultStore`].
//!
//! Mantém paridade matemática e estocológica 1:1 com [`crate::sqlite_adapter::SqliteCivicStore`]
//! e passa pela mesma bateria [`crate::conformance::run_oltp_conformance_suite`].

use std::collections::BTreeMap;

use capiba_core::civic_stoch::{ExilePhase, RehabLattice};
use capiba_core::ledger::{
    ChainVerification, GENESIS_HASH, LedgerRecord, compute_entry_hash, compute_merkle_root,
    verify_records, verify_records_from,
};
use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, OfficialOutcomeInput, ReputationInput, ReputationMetrics, SCALE,
    StructuralLoadInput, TemporalDeltas, compute_anti_shadow_reputation,
    compute_official_outcome_index, compute_structural_load_metrics,
};
use capiba_core::sha256::{sha256, sha256_hex};
use deadpool_postgres::{Config as PoolConfig, ManagerConfig, Pool, RecyclingMethod, Runtime};
use serde_json::{Value, json};
use tokio_postgres::NoTls;

use crate::algedonia_repo::SignalSummaryOut;
use crate::auth_repo::{CitizenAccount, EligibilityResult, stay_reason_label};
use crate::capital_repo::EquivocationCertificateOut;
use crate::db::DEFAULT_POLICY_DOMAINS;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut, LedgerEntryOut,
    canonical_json, utc_now_iso,
};
use crate::official_index::{
    EpistemicBlindSpotOut, OfficialOutcomeIndexOut, OfficialOutcomeIndicatorsOut,
};
use crate::ports::{
    BoxFuture, CapitalStorePort, CivicOltpStore, IdentityVaultStore, LedgerStorePort,
    OltpBackendKind, OltpHealthOut, PublicCdcBatch, RehabGovernancePort, TerritoryStorePort,
};
use crate::pqc::HybridKeypair;
use crate::reputation_repo::{
    ELIGIBLE_TIERS, OPEN_TIERS, ReputationMetricsOut, ReputationProfileOut,
    ReputationRankingItemOut, StructuralLoadOut, compute_level1_cue_from_profile, ppm_to_pct_opt,
};
use crate::territory_repo::{
    AuthorityUnitOut, AxisProvenanceSummary, CommunityOrgOut, DataProvenanceEntryOut,
    OscRehabStateOut, PublicFacilityOut, StoredRehabLogEntry, TerritoryDossierOut,
    TerritoryIndicatorOut, TerritoryOut, TerritoryProvenanceReportOut, default_osc_rehab_policy,
    is_synthetic_community_org, phase_to_str,
};

pub const POSTGRES_SCHEMA_SQL: &str = include_str!("../../../sql/schema_postgres.sql");
pub const POSTGRES_IDENTITY_SCHEMA_SQL: &str =
    include_str!("../../../sql/identity_schema_postgres.sql");

fn pg_err(context: &str, err: impl std::fmt::Display) -> StoreError {
    StoreError::BadRequest(format!("PostgreSQL ({context}): {err}"))
}

fn build_pg_pool(database_url: &str) -> StoreResult<Pool> {
    let url = database_url.trim();
    if url.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "URL PostgreSQL vazia.",
        )));
    }
    let mut cfg = PoolConfig::new();
    cfg.url = Some(url.to_owned());
    cfg.manager = Some(ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    });
    cfg.create_pool(Some(Runtime::Tokio1), NoTls)
        .map_err(|e| pg_err("create_pool", e))
}

#[derive(Clone)]
pub struct PostgresCivicStore {
    pool: Pool,
    read_only: bool,
}

impl PostgresCivicStore {
    pub fn connect(database_url: &str, read_only: bool) -> StoreResult<Self> {
        let pool = build_pg_pool(database_url)?;
        Ok(Self { pool, read_only })
    }

    async fn client(&self) -> StoreResult<deadpool_postgres::Object> {
        self.pool.get().await.map_err(|e| pg_err("pool_get", e))
    }

    pub async fn init_schema(&self) -> StoreResult<()> {
        if self.read_only {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "init_schema recusado em réplica somente-leitura (NodeRole::ReadReplica).",
                ),
            });
        }
        let client = self.client().await?;
        client
            .batch_execute(POSTGRES_SCHEMA_SQL)
            .await
            .map_err(|e| pg_err("init_schema", e))?;
        for &(code, label, loa, sub, prio, desc) in DEFAULT_POLICY_DOMAINS {
            client
                .execute(
                    "INSERT INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(code) DO NOTHING",
                    &[&code, &label, &loa, &sub, &(prio as i32), &desc],
                )
                .await
                .map_err(|e| pg_err("seed_domains", e))?;
        }
        Ok(())
    }

    pub async fn append_ledger_event(
        &self,
        event_type: &str,
        entity_id: &str,
        payload: &Value,
        created_at: Option<&str>,
    ) -> StoreResult<LedgerEntryOut> {
        if self.read_only {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from("Operação de escrita recusada em réplica somente-leitura."),
            });
        }
        let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);
        let payload_str = canonical_json(payload);
        let payload_hash = sha256_hex(payload_str.as_bytes());
        let mut client = self.client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| pg_err("ledger_tx", e))?;

        let last_row = tx
            .query_opt(
                "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(|e| pg_err("ledger_last", e))?;
        let (next_seq, prev_hash) = match last_row {
            None => (1_i64, String::from(GENESIS_HASH)),
            Some(r) => (r.get::<_, i64>(0) + 1, r.get::<_, String>(1)),
        };
        let entry_hash =
            compute_entry_hash(next_seq, event_type, entity_id, &payload_hash, &prev_hash, &ts);
        tx.execute(
            "INSERT INTO audit_ledger (
                seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &next_seq,
                &event_type,
                &entity_id,
                &payload_str,
                &payload_hash,
                &prev_hash,
                &entry_hash,
                &ts,
            ],
        )
        .await
        .map_err(|e| pg_err("ledger_insert", e))?;
        tx.commit().await.map_err(|e| pg_err("ledger_commit", e))?;

        Ok(LedgerEntryOut {
            seq: next_seq,
            event_type: String::from(event_type),
            entity_id: String::from(entity_id),
            payload_json: payload_str,
            payload_hash,
            prev_hash,
            entry_hash,
            created_at: ts,
        })
    }

    pub async fn create_signed_checkpoint(
        &self,
        external_anchor_ref: Option<&str>,
        keypair: Option<&HybridKeypair>,
        created_at: Option<&str>,
    ) -> StoreResult<LedgerCheckpointOut> {
        if self.read_only {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from("Operação de escrita recusada em réplica somente-leitura."),
            });
        }
        let client = self.client().await?;
        let last_end_opt: Option<i64> = client
            .query_one("SELECT MAX(seq_end) FROM ledger_checkpoints", &[])
            .await
            .map_err(|e| pg_err("cp_max", e))?
            .get(0);
        let seq_start = last_end_opt.map(|v| v + 1).unwrap_or(1);

        let rows = client
            .query(
                "SELECT seq, entry_hash FROM audit_ledger WHERE seq >= $1 ORDER BY seq ASC",
                &[&seq_start],
            )
            .await
            .map_err(|e| pg_err("cp_entries", e))?;
        if rows.is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "Nenhuma nova entrada no ledger para gerar checkpoint.",
            )));
        }
        let actual_start: i64 = rows[0].get(0);
        let actual_end: i64 = rows[rows.len() - 1].get(0);
        let hashes: Vec<String> = rows.into_iter().map(|r| r.get(1)).collect();
        let merkle_root = compute_merkle_root(&hashes)
            .ok_or_else(|| StoreError::BadRequest(String::from("Falha ao calcular Merkle root.")))?;
        let last_entry_hash = hashes[hashes.len() - 1].clone();
        let entry_count = hashes.len() as i64;
        let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);

        let (sig_scheme, sig_hex) = if let Some(kp) = keypair {
            let sign_msg = format!(
                "checkpoint|{actual_start}|{actual_end}|{merkle_root}|{last_entry_hash}|{ts}"
            );
            let env = kp.sign(sign_msg.as_bytes())?;
            (Some(env.signature_scheme), Some(env.combined_signature_hex))
        } else {
            (None, None)
        };

        let id_row = client
            .query_one(
                "INSERT INTO ledger_checkpoints (
                    seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 RETURNING id",
                &[
                    &actual_start,
                    &actual_end,
                    &entry_count,
                    &merkle_root,
                    &last_entry_hash,
                    &external_anchor_ref,
                    &sig_scheme,
                    &sig_hex,
                    &ts,
                ],
            )
            .await
            .map_err(|e| pg_err("cp_insert", e))?;
        let id: i64 = id_row.get(0);

        Ok(LedgerCheckpointOut {
            id,
            seq_start: actual_start,
            seq_end: actual_end,
            entry_count,
            merkle_root,
            last_entry_hash,
            external_anchor_ref: external_anchor_ref.map(String::from),
            signature_scheme: sig_scheme,
            signature_hex: sig_hex,
            created_at: ts,
        })
    }

    pub async fn get_territory_ancestry_pg(
        &self,
        territory_id: &str,
    ) -> StoreResult<Vec<String>> {
        let client = self.client().await?;
        pg_get_territory_ancestry(&client, territory_id).await
    }
}

fn parse_json_obj(raw: Option<String>) -> Value {
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn row_to_pg_territory(r: &tokio_postgres::Row) -> TerritoryOut {
    let meta_raw: Option<String> = r.get("metadata_json");
    TerritoryOut {
        id: r.get("id"),
        parent_id: r.get("parent_id"),
        level: r.get("level"),
        name: r.get("name"),
        ibge_code: r.get("ibge_code"),
        geometry_ref: r.get("geometry_ref"),
        centroid_lat: r.get("centroid_lat"),
        centroid_lon: r.get("centroid_lon"),
        metadata: parse_json_obj(meta_raw),
    }
}

async fn pg_get_territory_ancestry(
    client: &deadpool_postgres::Object,
    territory_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = client
        .query(
            "WITH RECURSIVE ancestry(id, parent_id, depth) AS (
                SELECT id, parent_id, 0 FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id, t.parent_id, a.depth + 1
                FROM territories t JOIN ancestry a ON t.id = a.parent_id
             )
             SELECT id FROM ancestry ORDER BY depth ASC",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("ancestry", e))?;
    if rows.is_empty() {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    }
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

async fn pg_signal_ids_for_entity(
    client: &deadpool_postgres::Object,
    entity_type: &str,
    entity_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = match entity_type {
        "facility" => client
            .query("SELECT id FROM algedonic_signals WHERE facility_id = $1", &[&entity_id])
            .await
            .map_err(|e| pg_err("sig_fac", e))?,
        "authority" => client
            .query(
                "SELECT DISTINCT s.id
                 FROM algedonic_signals s
                 LEFT JOIN signal_authority_targets sat ON sat.signal_id = s.id
                 WHERE s.primary_authority_unit_id = $1
                    OR (sat.authority_unit_id = $1 AND sat.status != 'reference_only')",
                &[&entity_id],
            )
            .await
            .map_err(|e| pg_err("sig_auth", e))?,
        "territory" => client
            .query(
                "WITH RECURSIVE subtree(id) AS (
                    SELECT id FROM territories WHERE id = $1
                    UNION ALL
                    SELECT t.id FROM territories t JOIN subtree s ON t.parent_id = s.id
                 )
                 SELECT id FROM algedonic_signals WHERE territory_id IN (SELECT id FROM subtree)",
                &[&entity_id],
            )
            .await
            .map_err(|e| pg_err("sig_terr", e))?,
        "mandate" => {
            let auth_row = client
                .query_opt(
                    "SELECT authority_unit_id FROM mandates WHERE id = $1",
                    &[&entity_id],
                )
                .await
                .map_err(|e| pg_err("sig_mandate_auth", e))?;
            let Some(ar) = auth_row else {
                return Ok(Vec::new());
            };
            let auth_id: String = ar.get(0);
            client
                .query(
                    "SELECT DISTINCT signal_id
                     FROM signal_authority_targets
                     WHERE mandate_id = $1 OR authority_unit_id = $2",
                    &[&entity_id, &auth_id],
                )
                .await
                .map_err(|e| pg_err("sig_mandate", e))?
        }
        "contractor" => client
            .query(
                "SELECT DISTINCT s.id
                 FROM public_contracts pc
                 JOIN contract_facilities cf ON cf.contract_id = pc.id
                 JOIN algedonic_signals s ON s.facility_id = cf.facility_id
                 WHERE pc.contractor_id = $1",
                &[&entity_id],
            )
            .await
            .map_err(|e| pg_err("sig_contractor", e))?,
        _ => {
            return Err(StoreError::BadRequest(format!(
                "entity_type inválido: {entity_type}"
            )));
        }
    };
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

async fn pg_compute_metrics_for_signals(
    client: &deadpool_postgres::Object,
    signal_ids: &[String],
    now_str: &str,
    min_quorum: i64,
    include_temporal_delta: bool,
    authority_filter: Option<&str>,
) -> StoreResult<ReputationMetrics> {
    if signal_ids.is_empty() {
        return Ok(compute_anti_shadow_reputation(ReputationInput {
            total_signals: 0,
            eligible_signals: 0,
            open_signals: 0,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum,
            deltas: TemporalDeltas::default(),
        }));
    }

    let sig_rows = client
        .query(
            "SELECT id, trust_tier, sla_due_at, created_at
             FROM algedonic_signals
             WHERE id = ANY($1)
             ORDER BY created_at ASC, id ASC",
            &[&signal_ids],
        )
        .await
        .map_err(|e| pg_err("sig_rows", e))?;

    let mut total_signals = 0_i64;
    let mut eligible_signals = 0_i64;
    let mut open_signals = 0_i64;
    let mut confirmed_resolutions = 0_i64;
    let mut overdue_or_escalated = 0_i64;
    let mut eligible_ordered_ids: Vec<String> = Vec::new();
    let mut active_sids: Vec<String> = Vec::new();

    for r in &sig_rows {
        let sid: String = r.get(0);
        let tier: String = r.get(1);
        let sla_due: Option<String> = r.get(2);
        if tier == "flagged_anomaly" {
            continue;
        }
        total_signals += 1;
        active_sids.push(sid.clone());
        if OPEN_TIERS.contains(&tier.as_str()) {
            open_signals += 1;
        }
        if ELIGIBLE_TIERS.contains(&tier.as_str()) {
            eligible_signals += 1;
            eligible_ordered_ids.push(sid.clone());
            if tier == "resolved_confirmed" {
                confirmed_resolutions += 1;
            } else {
                let overdue = sla_due.as_deref().is_some_and(|d| d < now_str);
                if overdue || tier == "escalated" {
                    overdue_or_escalated += 1;
                }
            }
        }
    }

    let (responses_total, contested_responses): (i64, i64) = if let Some(auth_id) = authority_filter {
        let row = client
            .query_one(
                "SELECT
                    COALESCE(SUM(CASE WHEN event_kind = 'authority_response' THEN 1 ELSE 0 END), 0)::BIGINT,
                    COALESCE(SUM(CASE WHEN event_kind = 'response_contested_by_community' THEN 1 ELSE 0 END), 0)::BIGINT
                 FROM authority_events
                 WHERE signal_id = ANY($1) AND authority_unit_id = $2",
                &[&active_sids, &auth_id],
            )
            .await
            .map_err(|e| pg_err("ae_counts_auth", e))?;
        (row.get(0), row.get(1))
    } else {
        let row = client
            .query_one(
                "SELECT
                    COALESCE(SUM(CASE WHEN event_kind = 'authority_response' THEN 1 ELSE 0 END), 0)::BIGINT,
                    COALESCE(SUM(CASE WHEN event_kind = 'response_contested_by_community' THEN 1 ELSE 0 END), 0)::BIGINT
                 FROM authority_events
                 WHERE signal_id = ANY($1)",
                &[&active_sids],
            )
            .await
            .map_err(|e| pg_err("ae_counts_all", e))?;
        (row.get(0), row.get(1))
    };

    let deltas = if include_temporal_delta && eligible_ordered_ids.len() >= 4 {
        let mid = eligible_ordered_ids.len() / 2;
        let earlier = Box::pin(pg_compute_metrics_for_signals(
            client,
            &eligible_ordered_ids[..mid],
            now_str,
            1,
            false,
            authority_filter,
        ))
        .await?;
        let recent = Box::pin(pg_compute_metrics_for_signals(
            client,
            &eligible_ordered_ids[mid..],
            now_str,
            1,
            false,
            authority_filter,
        ))
        .await?;
        let diff = |r: Option<i64>, e: Option<i64>| match (r, e) {
            (Some(rv), Some(ev)) => Some(rv - ev),
            _ => None,
        };
        TemporalDeltas {
            resolution_confirmed_ppm: diff(
                recent.resolution_confirmed_ppm,
                earlier.resolution_confirmed_ppm,
            ),
            sla_compliance_ppm: diff(recent.sla_compliance_ppm, earlier.sla_compliance_ppm),
            response_integrity_ppm: diff(
                recent.response_integrity_ppm,
                earlier.response_integrity_ppm,
            ),
        }
    } else {
        TemporalDeltas::default()
    };

    Ok(compute_anti_shadow_reputation(ReputationInput {
        total_signals,
        eligible_signals,
        open_signals,
        confirmed_resolutions,
        responses_total,
        contested_responses,
        overdue_or_escalated,
        min_quorum,
        deltas,
    }))
}

async fn pg_evaluate_structural_load(
    client: &deadpool_postgres::Object,
    territory_id: Option<&str>,
) -> StoreResult<StructuralLoadOut> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga não mapeada"),
            explanation: String::from(
                "Sem vínculo territorial específico para estimar sobrecarga ou subfinanciamento.",
            ),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: BTreeMap::new(),
        });
    };
    let Ok(ancestry) = pg_get_territory_ancestry(client, tid).await else {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga não mapeada"),
            explanation: String::from("Território não encontrado na base de indicadores públicos."),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: BTreeMap::new(),
        });
    };

    let mut metrics_x10000: BTreeMap<String, i64> = BTreeMap::new();
    let mut metrics: BTreeMap<String, f64> = BTreeMap::new();
    let mut mun_tid: Option<String> = None;

    for anc in &ancestry {
        if mun_tid.is_none() {
            let lvl: Option<String> = client
                .query_opt("SELECT level FROM territories WHERE id = $1", &[anc])
                .await
                .map_err(|e| pg_err("load_lvl", e))?
                .map(|r| r.get(0));
            if lvl.as_deref() == Some("municipality") {
                mun_tid = Some(anc.clone());
            }
        }
        let rows = client
            .query(
                "SELECT metric_key, metric_value_x10000
                 FROM territory_indicators
                 WHERE territory_id = $1
                   AND metric_key IN ('habitantes_por_ct', 'indice_cobertura_rede_protecao', 'populacao_0_17', 'populacao_total')
                 ORDER BY reference_year DESC",
                &[anc],
            )
            .await
            .map_err(|e| pg_err("load_ind", e))?;
        for r in rows {
            let k: String = r.get(0);
            let v: i64 = r.get(1);
            metrics_x10000.entry(k.clone()).or_insert(v);
            metrics.entry(k).or_insert((v as f64) / 10_000.0);
        }
        if (metrics_x10000.contains_key("habitantes_por_ct")
            || metrics_x10000.contains_key("indice_cobertura_rede_protecao"))
            && mun_tid.is_some()
        {
            break;
        }
    }

    let ref_tid = mun_tid.as_deref().unwrap_or(tid);
    let latest_fy: Option<i32> = client
        .query_one(
            "SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = $1",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("load_fy", e))?
        .get(0);
    let loa_totals = if let Some(fy) = latest_fy {
        let r = client
            .query_one(
                "SELECT COALESCE(SUM(authorized_cents), 0)::BIGINT, COALESCE(SUM(paid_cents), 0)::BIGINT
                 FROM budget_execution_loa WHERE territory_id = $1 AND fiscal_year = $2",
                &[&ref_tid, &fy],
            )
            .await
            .map_err(|e| pg_err("load_loa", e))?;
        Some((r.get::<_, i64>(0), r.get::<_, i64>(1)))
    } else {
        None
    };

    let raw_facilities_count: i64 = client
        .query_one(
            "WITH RECURSIVE territory_subtree(id) AS (
                SELECT id FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
             )
             SELECT COUNT(*)::BIGINT FROM public_facilities WHERE territory_id IN (SELECT id FROM territory_subtree)",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("load_fac_cnt", e))?
        .get(0);

    let axis_b_ingested: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM territory_data_provenance
             WHERE territory_id = $1 AND axis_code = 'B' AND status IN ('ingested', 'measured_zero')",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("load_axb", e))?
        .get(0);

    let facilities_count_opt =
        (raw_facilities_count > 0 || axis_b_ingested > 0).then_some(raw_facilities_count);

    let hab_por_ct_x100 = metrics_x10000
        .get("habitantes_por_ct")
        .copied()
        .map(|v| (v + 50) / 100);
    let cobertura_pct_x100 = metrics_x10000
        .get("indice_cobertura_rede_protecao")
        .copied()
        .map(|v| (v + 50) / 100);
    let population_total = metrics_x10000
        .get("populacao_total")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p > 0);
    let (loa_authorized_cents, loa_paid_cents) = match loa_totals {
        Some((auth, paid)) if auth > 0 => (Some(auth), Some(paid)),
        _ => (None, None),
    };

    let core_load = compute_structural_load_metrics(&StructuralLoadInput {
        hab_por_ct_x100,
        cobertura_pct_x100,
        population_total,
        facilities_count: facilities_count_opt,
        loa_authorized_cents,
        loa_paid_cents,
    });

    if let Some(fc) = facilities_count_opt {
        metrics.insert(String::from("public_facilities_count"), fc as f64);
    }

    if core_load.level == "unknown" {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga em apuração"),
            explanation: String::from(
                "Indicadores de Eixo B (equipamentos) e LOA ainda não carregados para este território (A-mark).",
            ),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: metrics,
        });
    }

    if let Some(rate_x100) = core_load.facilities_per_100k_x100 {
        metrics.insert(
            String::from("public_facilities_per_100k"),
            (rate_x100 as f64) / 100.0,
        );
    }
    if let Some(exec_ppm) = core_load.loa_execution_ppm {
        metrics.insert(
            String::from("loa_execution_pct"),
            ((exec_ppm as f64) / 10_000.0 * 10.0).round() / 10.0,
        );
    }
    if let Some(auth_pc_cents) = core_load.loa_authorized_per_capita_cents {
        metrics.insert(
            String::from("loa_authorized_per_capita_brl"),
            (auth_pc_cents as f64) / 100.0,
        );
    }

    Ok(StructuralLoadOut {
        level: String::from(core_load.level),
        label: String::from(match core_load.level {
            "severe_underfunding" => "Subfinanciamento / Sobrecarga Severa",
            "high_load" => "Alta Carga Estrutural",
            _ => "Carga Dentro da Referência",
        }),
        explanation: String::from("Carga estrutural calculada via Postgres MVCC."),
        framing: String::from(core_load.framing),
        v_struct_ppm: core_load.v_struct_ppm,
        v_op_ppm: core_load.v_op_ppm,
        indicators: metrics,
    })
}

async fn pg_evaluate_official_outcome_index(
    client: &deadpool_postgres::Object,
    territory_id: Option<&str>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let exists = client
        .query_opt("SELECT id FROM territories WHERE id = $1", &[&tid])
        .await
        .map_err(|e| pg_err("oi_exists", e))?;
    if exists.is_none() {
        return Ok(None);
    }

    let ancestry = pg_get_territory_ancestry(client, tid)
        .await
        .unwrap_or_else(|_| vec![tid.to_owned()]);
    let mut indicator_chain: Vec<String> = Vec::new();
    let mut municipality_tid: Option<String> = None;
    for anc in &ancestry {
        let lvl: Option<String> = client
            .query_opt("SELECT level FROM territories WHERE id = $1", &[anc])
            .await
            .map_err(|e| pg_err("oi_lvl", e))?
            .map(|r| r.get(0));
        indicator_chain.push(anc.clone());
        if lvl.as_deref() == Some("municipality") {
            municipality_tid = Some(anc.clone());
            break;
        }
    }
    if indicator_chain.is_empty() {
        indicator_chain.push(tid.to_owned());
    }
    let prov_and_loa_tid = municipality_tid.unwrap_or_else(|| tid.to_owned());

    let mut raw_indicators: BTreeMap<String, i64> = BTreeMap::new();
    for anc in &indicator_chain {
        let rows = client
            .query(
                "SELECT metric_key, metric_value_x10000
                 FROM territory_indicators
                 WHERE territory_id = $1
                   AND metric_key IN (
                       'ideb_anos_iniciais', 'ideb_anos_finais', 'taxa_mortalidade_infantil',
                       'saneamento_adequado_pct', 'taxa_alfabetizacao_pct',
                       'renda_domiciliar_per_capita_brl', 'pib_per_capita_brl',
                       'populacao_total', 'populacao_0_17'
                   )
                 ORDER BY reference_year DESC, updated_at DESC, id DESC",
                &[anc],
            )
            .await
            .map_err(|e| pg_err("oi_ind", e))?;
        for r in rows {
            raw_indicators.entry(r.get(0)).or_insert(r.get(1));
        }
    }

    let latest_fy: Option<i32> = client
        .query_one(
            "SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = $1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("oi_fy", e))?
        .get(0);
    let loa_execution_ppm = if let Some(fy) = latest_fy {
        let r = client
            .query_one(
                "SELECT COALESCE(SUM(authorized_cents), 0)::BIGINT, COALESCE(SUM(paid_cents), 0)::BIGINT
                 FROM budget_execution_loa WHERE territory_id = $1 AND fiscal_year = $2",
                &[&prov_and_loa_tid, &fy],
            )
            .await
            .map_err(|e| pg_err("oi_loa", e))?;
        let auth_c: i64 = r.get(0);
        let paid_c: i64 = r.get(1);
        if auth_c > 0 {
            Some(paid_c.saturating_mul(SCALE) / auth_c)
        } else {
            None
        }
    } else {
        None
    };

    let prov_rows = client
        .query(
            "SELECT source_code, status FROM territory_data_provenance WHERE territory_id = $1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("oi_prov", e))?;

    let mut prov_by_source: BTreeMap<String, String> = BTreeMap::new();
    let mut ingested_sources = 0_u32;
    let mut measured_zero_sources = 0_u32;
    let mut inapplicable_sources = 0_u32;
    let mut entity_omissions_verified = 0_u32;
    let mut pending_connectors = 0_u32;
    let mut unavailable_sources = 0_u32;
    for r in prov_rows {
        let code: String = r.get(0);
        let status: String = r.get(1);
        match status.as_str() {
            "ingested" => ingested_sources += 1,
            "measured_zero" => measured_zero_sources += 1,
            "inapplicable" => inapplicable_sources += 1,
            "entity_omission_verified" => entity_omissions_verified += 1,
            "connector_pending" => pending_connectors += 1,
            "source_unavailable" => unavailable_sources += 1,
            _ => {}
        }
        prov_by_source.insert(code, status);
    }

    let fac_counts = client
        .query_one(
            "WITH RECURSIVE territory_subtree(id) AS (
                SELECT id FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
             )
             SELECT
                COALESCE(SUM(CASE WHEN facility_type IN ('ubs', 'caps', 'hospital_or_upa') THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN facility_type IN ('school', 'daycare') THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN facility_type IN ('cultural_space', 'sports_space') THEN 1 ELSE 0 END), 0)::BIGINT
             FROM public_facilities
             WHERE territory_id IN (SELECT id FROM territory_subtree)",
            &[&tid],
        )
        .await
        .map_err(|e| pg_err("oi_fac", e))?;
    let cnes_count: i64 = fac_counts.get(0);
    let school_count: i64 = fac_counts.get(1);
    let cultural_count: i64 = fac_counts.get(2);

    let ideb_ai_x10000 = raw_indicators.get("ideb_anos_iniciais").copied();
    let ideb_af_x10000 = raw_indicators.get("ideb_anos_finais").copied();
    let mort_inf_x10000 = raw_indicators.get("taxa_mortalidade_infantil").copied();
    let san_pct_x10000 = raw_indicators.get("saneamento_adequado_pct").copied();
    let lit_pct_x10000 = raw_indicators.get("taxa_alfabetizacao_pct").copied();
    let renda_pc_x10000 = raw_indicators.get("renda_domiciliar_per_capita_brl").copied();
    let pib_pc_x10000 = raw_indicators.get("pib_per_capita_brl").copied();
    let pop_total = raw_indicators
        .get("populacao_total")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);
    let pop_youth = raw_indicators
        .get("populacao_0_17")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);

    let is_source_audited = |src: &str| -> bool {
        matches!(
            prov_by_source.get(src).map(String::as_str),
            Some("ingested" | "measured_zero")
        )
    };
    let cnes_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited("cnes_datasus")
    {
        Some((i128::from(cnes_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };
    let schools_per_10k_youth_x100 = if let Some(youth) = pop_youth
        && is_source_audited("inep_censo_escolar")
    {
        Some((i128::from(school_count.max(0)) * 1_000_000 / i128::from(youth)) as i64)
    } else {
        None
    };
    let cultural_sports_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited("mapas_culturais")
    {
        Some((i128::from(cultural_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };
    let pncp_transparency_ppm = match prov_by_source.get("pncp_contracts").map(String::as_str) {
        Some("ingested" | "measured_zero") => Some(SCALE),
        _ => None,
    };
    let audited_ok = ingested_sources
        .saturating_add(measured_zero_sources)
        .saturating_add(inapplicable_sources);
    let prov_denom = audited_ok.saturating_add(entity_omissions_verified);
    let official_provenance_coverage_ppm = if prov_denom >= 3 {
        Some((i64::from(audited_ok).saturating_mul(SCALE)) / i64::from(prov_denom))
    } else {
        None
    };

    let div_round = |v: i64, d: i64| -> i64 { (v + v.signum() * (d / 2)) / d };
    let score = compute_official_outcome_index(&OfficialOutcomeInput {
        ideb_anos_iniciais_x10: ideb_ai_x10000.map(|v| div_round(v, 1_000)),
        ideb_anos_finais_x10: ideb_af_x10000.map(|v| div_round(v, 1_000)),
        infant_mortality_x100: mort_inf_x10000.map(|v| div_round(v, 100)),
        sanitation_pct_x10: san_pct_x10000.map(|v| div_round(v, 1_000)),
        literacy_pct_x10: lit_pct_x10000.map(|v| div_round(v, 1_000)),
        loa_execution_ppm,
        cnes_per_100k_x100,
        schools_per_10k_youth_x100,
        official_provenance_coverage_ppm,
        pncp_transparency_ppm,
        cultural_sports_per_100k_x100,
        ingested_sources,
        entity_omissions_verified,
        pending_connectors,
        unavailable_sources,
        measured_zero_sources,
        inapplicable_sources,
    });

    let x10000_to_f64 = |opt: Option<i64>| opt.map(|v| (v as f64) / 10_000.0);
    let blind_spot = Some(EpistemicBlindSpotOut {
        warning: false,
        reason_code: String::from("none"),
        label: String::from("Sem alerta de silêncio epistêmico"),
        detail: String::from("Avaliação epistêmica sincronizada."),
        signals_count: 0,
        official_vulnerability_markers: 0,
        chao2_total_lower_bound: 0,
        unobserved_lower_bound: 0,
        meng_abs_bias_ppm: 0,
        debiased_level_ppm: score.final_score_ppm,
    });

    Ok(Some(OfficialOutcomeIndexOut {
        base_outcome_ppm: score.base_outcome_ppm,
        base_outcome_pct: ppm_to_pct_opt(score.base_outcome_ppm),
        opacity_penalty_ppm: score.opacity_penalty_ppm,
        opacity_penalty_pct: ppm_to_pct_opt(Some(score.opacity_penalty_ppm)).unwrap_or(0.0),
        final_score_ppm: score.final_score_ppm,
        final_score_pct: ppm_to_pct_opt(score.final_score_ppm),
        audited_metrics_count: score.audited_metrics_count,
        ingested_sources,
        measured_zero_sources,
        inapplicable_sources,
        entity_omissions_verified,
        pending_connectors,
        unavailable_sources,
        not_audited_sources_count: score.not_audited_sources_count,
        opacity_alert: score.opacity_alert,
        verdict_code: String::from(score.verdict_code),
        verdict_label: String::from(score.verdict_label_pt()),
        binding_axis: score.binding_axis.map(String::from),
        s_vital_ppm: score.s_vital_ppm,
        s_epi_ppm: score.s_epi_ppm,
        s_gov_ppm: score.s_gov_ppm,
        s_vital_pct: ppm_to_pct_opt(score.s_vital_ppm),
        s_epi_pct: ppm_to_pct_opt(score.s_epi_ppm),
        s_gov_pct: ppm_to_pct_opt(score.s_gov_ppm),
        critical_vital_alert: score.critical_vital_alert,
        epistemic_blind_spot: blind_spot,
        zero_synthetic_policy: true,
        indicators: OfficialOutcomeIndicatorsOut {
            ideb_anos_iniciais: x10000_to_f64(ideb_ai_x10000),
            ideb_anos_finais: x10000_to_f64(ideb_af_x10000),
            taxa_mortalidade_infantil: x10000_to_f64(mort_inf_x10000),
            saneamento_adequado_pct: x10000_to_f64(san_pct_x10000),
            taxa_alfabetizacao_pct: x10000_to_f64(lit_pct_x10000),
            renda_domiciliar_per_capita_brl: x10000_to_f64(renda_pc_x10000),
            pib_per_capita_brl: x10000_to_f64(pib_pc_x10000),
            loa_execution_ppm,
            loa_execution_pct: ppm_to_pct_opt(loa_execution_ppm),
            cnes_per_100k: cnes_per_100k_x100.map(|v| (v as f64) / 100.0),
            schools_per_10k_youth: schools_per_10k_youth_x100.map(|v| (v as f64) / 100.0),
            official_provenance_coverage_pct: ppm_to_pct_opt(official_provenance_coverage_ppm),
            pncp_transparency_pct: ppm_to_pct_opt(pncp_transparency_ppm),
            cultural_sports_per_100k: cultural_sports_per_100k_x100.map(|v| (v as f64) / 100.0),
        },
    }))
}

async fn pg_refresh_territory_stoch_snapshot(
    client: &deadpool_postgres::Object,
    territory_id: &str,
) -> StoreResult<()> {
    let row = client
        .query_opt(
            "SELECT name, level FROM territories WHERE id = $1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("snap_terr", e))?;
    let Some(tr) = row else {
        return Ok(());
    };
    let name: String = tr.get(0);
    let level: String = tr.get(1);
    let uf_code = territory_id
        .strip_prefix("br-")
        .and_then(|s| s.split('-').next())
        .filter(|uf| uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic()))
        .map(|uf| uf.to_ascii_uppercase());

    let now_str = utc_now_iso();
    let sids = pg_signal_ids_for_entity(client, "territory", territory_id).await?;
    let rep: ReputationMetricsOut =
        pg_compute_metrics_for_signals(client, &sids, &now_str, DEFAULT_MIN_QUORUM, false, None)
            .await?
            .into();
    let load = pg_evaluate_structural_load(client, Some(territory_id)).await?;
    let oi = pg_evaluate_official_outcome_index(client, Some(territory_id)).await?;
    let cue = compute_level1_cue_from_profile(&rep, oi.as_ref());

    let packed_i32 = i32::from(cue.pack());
    let official_score = oi.as_ref().and_then(|o| o.final_score_ppm);
    let s_epi = oi.as_ref().and_then(|o| o.s_epi_ppm);
    let s_vital = oi.as_ref().and_then(|o| o.s_vital_ppm);
    let s_gov = oi.as_ref().and_then(|o| o.s_gov_ppm);
    let crit_vital = i32::from(oi.as_ref().is_some_and(|o| o.critical_vital_alert));
    let opacity_alert = i32::from(oi.as_ref().is_some_and(|o| o.opacity_alert));
    let blind_spot = i32::from(
        oi.as_ref()
            .and_then(|o| o.epistemic_blind_spot.as_ref())
            .is_some_and(|b| b.warning),
    );

    client
        .execute(
            "INSERT INTO territory_stoch_snapshots (
                territory_id, territory_name, territory_level, uf_code, level1_packed_byte,
                reputation_verdict, leontief_floor_ppm, official_score_ppm,
                s_epi_ppm, s_vital_ppm, s_gov_ppm, v_struct_ppm, v_op_ppm,
                critical_vital_alert, opacity_alert, blind_spot_warning, computed_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
             ON CONFLICT(territory_id) DO UPDATE SET
                territory_name = excluded.territory_name,
                territory_level = excluded.territory_level,
                uf_code = excluded.uf_code,
                level1_packed_byte = excluded.level1_packed_byte,
                reputation_verdict = excluded.reputation_verdict,
                leontief_floor_ppm = excluded.leontief_floor_ppm,
                official_score_ppm = excluded.official_score_ppm,
                s_epi_ppm = excluded.s_epi_ppm,
                s_vital_ppm = excluded.s_vital_ppm,
                s_gov_ppm = excluded.s_gov_ppm,
                v_struct_ppm = excluded.v_struct_ppm,
                v_op_ppm = excluded.v_op_ppm,
                critical_vital_alert = excluded.critical_vital_alert,
                opacity_alert = excluded.opacity_alert,
                blind_spot_warning = excluded.blind_spot_warning,
                computed_at = excluded.computed_at",
            &[
                &territory_id,
                &name,
                &level,
                &uf_code,
                &packed_i32,
                &rep.verdict,
                &rep.leontief_floor_ppm,
                &official_score,
                &s_epi,
                &s_vital,
                &s_gov,
                &load.v_struct_ppm,
                &load.v_op_ppm,
                &crit_vital,
                &opacity_alert,
                &blind_spot,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("snap_upsert", e))?;
    Ok(())
}

async fn pg_latest_checkpoint(
    client: &deadpool_postgres::Object,
) -> StoreResult<Option<LedgerCheckpointOut>> {
    let opt = client
        .query_opt(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints
             ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await
        .map_err(|e| pg_err("cp_latest", e))?;
    Ok(opt.map(|r| LedgerCheckpointOut {
        id: r.get(0),
        seq_start: r.get(1),
        seq_end: r.get(2),
        entry_count: r.get(3),
        merkle_root: r.get(4),
        last_entry_hash: r.get(5),
        external_anchor_ref: r.get(6),
        signature_scheme: r.get(7),
        signature_hex: r.get(8),
        created_at: r.get(9),
    }))
}

async fn pg_verify_full_chain(
    client: &deadpool_postgres::Object,
) -> StoreResult<ChainVerification> {
    let rows = client
        .query(
            "SELECT seq, event_type, entity_id, payload_json,
                    payload_hash, prev_hash, entry_hash, created_at
             FROM audit_ledger
             ORDER BY seq ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("verify_full", e))?;
    let records: Vec<LedgerRecord> = rows
        .into_iter()
        .map(|r| LedgerRecord {
            seq: r.get(0),
            event_type: r.get(1),
            entity_id: r.get(2),
            payload_json: r.get(3),
            payload_hash: r.get(4),
            prev_hash: r.get(5),
            entry_hash: r.get(6),
            created_at: r.get(7),
        })
        .collect();
    Ok(verify_records(&records))
}

async fn pg_verify_incremental_from_checkpoint(
    client: &deadpool_postgres::Object,
) -> StoreResult<IncrementalLedgerVerification> {
    let Some(cp) = pg_latest_checkpoint(client).await? else {
        let ver = pg_verify_full_chain(client).await?;
        return Ok(IncrementalLedgerVerification {
            valid: ver.valid,
            checked_entries: ver.checked_entries,
            delta_checked_entries: ver.checked_entries,
            last_entry_hash: ver.last_entry_hash,
            error: ver.error,
            checkpoint_seq_end: None,
            verify_mode: String::from("full"),
        });
    };

    let cp_hash_row = client
        .query_opt(
            "SELECT entry_hash FROM audit_ledger WHERE seq = $1",
            &[&cp.seq_end],
        )
        .await
        .map_err(|e| pg_err("verify_cp_hash", e))?;
    let Some(actual_cp_hash) = cp_hash_row.map(|r| r.get::<_, String>(0)) else {
        return Ok(IncrementalLedgerVerification {
            valid: false,
            checked_entries: 0,
            delta_checked_entries: 0,
            last_entry_hash: String::from(GENESIS_HASH),
            error: Some(format!(
                "Checkpoint #{} aponta para seq_end={} ausente no audit_ledger.",
                cp.id, cp.seq_end
            )),
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    };
    if actual_cp_hash != cp.last_entry_hash {
        return Ok(IncrementalLedgerVerification {
            valid: false,
            checked_entries: usize::try_from(cp.seq_end.max(0)).unwrap_or(0),
            delta_checked_entries: 0,
            last_entry_hash: actual_cp_hash,
            error: Some(format!(
                "Divergência no checkpoint #{} (seq_end={}): last_entry_hash não confere.",
                cp.id, cp.seq_end
            )),
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    }

    let delta_rows = client
        .query(
            "SELECT seq, event_type, entity_id, payload_json,
                    payload_hash, prev_hash, entry_hash, created_at
             FROM audit_ledger
             WHERE seq > $1
             ORDER BY seq ASC",
            &[&cp.seq_end],
        )
        .await
        .map_err(|e| pg_err("verify_delta", e))?;
    let delta: Vec<LedgerRecord> = delta_rows
        .into_iter()
        .map(|r| LedgerRecord {
            seq: r.get(0),
            event_type: r.get(1),
            entity_id: r.get(2),
            payload_json: r.get(3),
            payload_hash: r.get(4),
            prev_hash: r.get(5),
            entry_hash: r.get(6),
            created_at: r.get(7),
        })
        .collect();

    let base_count = usize::try_from(cp.seq_end.max(0)).unwrap_or(0);
    if delta.is_empty() {
        return Ok(IncrementalLedgerVerification {
            valid: true,
            checked_entries: base_count,
            delta_checked_entries: 0,
            last_entry_hash: cp.last_entry_hash,
            error: None,
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    }
    let delta_ver = verify_records_from(&delta, cp.seq_end + 1, &cp.last_entry_hash);
    Ok(IncrementalLedgerVerification {
        valid: delta_ver.valid,
        checked_entries: base_count.saturating_add(delta_ver.checked_entries),
        delta_checked_entries: delta_ver.checked_entries,
        last_entry_hash: delta_ver.last_entry_hash,
        error: delta_ver.error,
        checkpoint_seq_end: Some(cp.seq_end),
        verify_mode: String::from("incremental"),
    })
}

fn decode_hex32(hex_str: &str, label: &str) -> StoreResult<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| StoreError::BadRequest(format!("{label} inválido (esperado hex 32 bytes).")))?;
    bytes
        .try_into()
        .map_err(|_| StoreError::BadRequest(format!("{label} deve ter exatamente 32 bytes.")))
}

async fn pg_load_and_replay_rehab(
    client: &deadpool_postgres::Object,
    org_id: &str,
) -> StoreResult<(RehabLattice, Vec<StoredRehabLogEntry>, u64, String)> {
    let exists = client
        .query_opt("SELECT id FROM community_orgs WHERE id = $1", &[&org_id])
        .await
        .map_err(|e| pg_err("rehab_org", e))?;
    if exists.is_none() {
        return Err(StoreError::NotFound(format!("OSC inexistente: {org_id}")));
    }
    let policy = default_osc_rehab_policy();
    let subject_id = sha256(org_id.as_bytes());
    let mut lattice = RehabLattice::new_active_for(subject_id);

    let row = client
        .query_opt(
            "SELECT fraud_votes_json, rehab_votes_json, vigil_ticks, updated_at
             FROM community_org_rehab_states WHERE org_id = $1",
            &[&org_id],
        )
        .await
        .map_err(|e| pg_err("rehab_state", e))?;
    let Some(r) = row else {
        return Ok((lattice, Vec::new(), 0, utc_now_iso()));
    };
    let fv_raw: String = r.get(0);
    let vigil_ticks_i64: i64 = r.get(2);
    let updated_at: String = r.get(3);
    let logs: Vec<StoredRehabLogEntry> = serde_json::from_str(&fv_raw).unwrap_or_default();
    for ev in &logs {
        let voter_id = decode_hex32(&ev.voter_id_hex, "voter_id_hex")?;
        match ev.kind.as_str() {
            "quarantine" => {
                let d_hex = ev.fraud_digest_hex.as_deref().unwrap_or("");
                let digest = decode_hex32(d_hex, "fraud_digest_hex")?;
                let _ = lattice.vote_quarantine_verified(&policy, voter_id, ExilePhase::Active, digest);
            }
            "advance" => {
                let _ = lattice.vote_advance_verified(&policy, voter_id, ExilePhase::Active, ev.vigil_ticks);
            }
            _ => {}
        }
    }
    Ok((lattice, logs, vigil_ticks_i64.max(0) as u64, updated_at))
}

impl TerritoryStorePort for PostgresCivicStore {
    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>> {
        let tid = territory_id.to_owned();
        Box::pin(async move {
            let client = self.client().await?;
            let trow = client
                .query_opt("SELECT * FROM territories WHERE id = $1", &[&tid])
                .await
                .map_err(|e| pg_err("dossier_terr", e))?;
            let Some(tr) = trow else {
                return Err(StoreError::NotFound(format!("Território inexistente: {tid}")));
            };
            let territory = row_to_pg_territory(&tr);

            let child_rows = client
                .query(
                    "SELECT * FROM territories
                     WHERE parent_id = $1
                     ORDER BY CASE level
                         WHEN 'rpa_or_district' THEN 1
                         WHEN 'neighborhood' THEN 2
                         WHEN 'census_tract' THEN 3
                         WHEN 'custom_zone' THEN 4
                         ELSE 5
                     END, name ASC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_children", e))?;
            let children: Vec<TerritoryOut> =
                child_rows.iter().map(row_to_pg_territory).collect();

            let ind_rows = client
                .query(
                    "SELECT metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url
                     FROM territory_indicators
                     WHERE territory_id = $1
                     ORDER BY metric_key ASC, reference_year DESC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_ind", e))?;
            let indicators: Vec<TerritoryIndicatorOut> = ind_rows
                .into_iter()
                .map(|r| {
                    let val_x10000: i64 = r.get(1);
                    TerritoryIndicatorOut {
                        metric_key: r.get(0),
                        metric_value: (val_x10000 as f64) / 10_000.0,
                        metric_value_x10000: val_x10000,
                        unit: r.get(2),
                        reference_year: r.get(3),
                        source_name: r.get(4),
                        source_url: r.get(5),
                    }
                })
                .collect();

            let fac_rows = client
                .query(
                    "WITH RECURSIVE subtree(id) AS (
                        SELECT id FROM territories WHERE id = $1
                        UNION ALL
                        SELECT t.id FROM territories t JOIN subtree s ON t.parent_id = s.id
                     )
                     SELECT id, territory_id, facility_type, managing_sphere, policy_domain_code,
                            managing_authority_id, name, address, lat, lon, source_name, metadata_json
                     FROM public_facilities
                     WHERE territory_id IN (SELECT id FROM subtree)
                     ORDER BY facility_type ASC, name ASC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_fac", e))?;
            let mut facilities = Vec::with_capacity(fac_rows.len());
            let mut facilities_by_type = BTreeMap::new();
            for r in fac_rows {
                let ftype: String = r.get(2);
                *facilities_by_type.entry(ftype.clone()).or_insert(0) += 1;
                facilities.push(PublicFacilityOut {
                    id: r.get(0),
                    territory_id: r.get(1),
                    facility_type: ftype,
                    managing_sphere: r.get(3),
                    policy_domain_code: r.get(4),
                    managing_authority_id: r.get(5),
                    name: r.get(6),
                    address: r.get(7),
                    lat: r.get(8),
                    lon: r.get(9),
                    source_name: r.get(10),
                    metadata: parse_json_obj(r.get(11)),
                });
            }

            let auth_rows = client
                .query(
                    "WITH RECURSIVE anc(id, parent_id) AS (
                        SELECT id, parent_id FROM territories WHERE id = $1
                        UNION ALL
                        SELECT t.id, t.parent_id FROM territories t JOIN anc a ON t.id = a.parent_id
                     )
                     SELECT DISTINCT u.id, u.parent_unit_id, u.name, u.branch, u.unit_kind, u.scope_level,
                            u.can_receive_direct_dispatch::BIGINT, u.escalation_target_id, u.sla_days::BIGINT,
                            u.official_channels_json, u.active::BIGINT
                     FROM authority_units u
                     JOIN authority_territories at ON at.authority_unit_id = u.id
                     WHERE at.territory_id IN (SELECT id FROM anc) AND u.active = 1
                     ORDER BY CASE u.scope_level
                         WHEN 'sub_municipal' THEN 1
                         WHEN 'municipal' THEN 2
                         WHEN 'state' THEN 3
                         ELSE 4
                     END, u.name ASC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_auth", e))?;
            let authorities: Vec<AuthorityUnitOut> = auth_rows
                .into_iter()
                .map(|r| AuthorityUnitOut {
                    id: r.get(0),
                    parent_unit_id: r.get(1),
                    name: r.get(2),
                    branch: r.get(3),
                    unit_kind: r.get(4),
                    scope_level: r.get(5),
                    can_receive_direct_dispatch: r.get::<_, i64>(6) != 0,
                    escalation_target_id: r.get(7),
                    sla_days: r.get(8),
                    official_channels: parse_json_obj(r.get(9)),
                    active: r.get::<_, i64>(10) != 0,
                })
                .collect();

            let org_rows = client
                .query(
                    "WITH RECURSIVE subtree(id) AS (
                        SELECT id FROM territories WHERE id = $1
                        UNION ALL
                        SELECT t.id FROM territories t JOIN subtree s ON t.parent_id = s.id
                     )
                     SELECT id, name, territory_id, org_type, verification_status, contact_public_json, created_at
                     FROM community_orgs
                     WHERE territory_id IN (SELECT id FROM subtree)
                     ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_orgs", e))?;
            let community_orgs: Vec<CommunityOrgOut> = org_rows
                .into_iter()
                .map(|r| CommunityOrgOut {
                    id: r.get(0),
                    name: r.get(1),
                    territory_id: r.get(2),
                    org_type: r.get(3),
                    verification_status: r.get(4),
                    contact_public: parse_json_obj(r.get(5)),
                    created_at: r.get(6),
                })
                .collect();

            let sig_rows = client
                .query(
                    "WITH RECURSIVE subtree(id) AS (
                        SELECT id FROM territories WHERE id = $1
                        UNION ALL
                        SELECT t.id FROM territories t JOIN subtree s ON t.parent_id = s.id
                     )
                     SELECT s.id, s.protocol_code, s.territory_id, t.name, s.facility_id,
                            s.policy_domain_code, s.demand_nature, s.federative_sphere,
                            s.primary_authority_unit_id, au.name, s.current_escalation_stage::BIGINT,
                            s.severity::BIGINT, s.summary, s.external_protocol_channel, s.external_protocol_code,
                            s.location_verification_status, s.trust_tier, s.algedonic_score_x100,
                            s.created_at, s.updated_at, s.sla_due_at,
                            (SELECT COUNT(*)::BIGINT FROM signal_corroborations sc WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'),
                            (SELECT COUNT(*)::BIGINT FROM signal_corroborations sc WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org')
                     FROM algedonic_signals s
                     LEFT JOIN territories t ON t.id = s.territory_id
                     LEFT JOIN authority_units au ON au.id = s.primary_authority_unit_id
                     WHERE s.territory_id IN (SELECT id FROM subtree) AND s.trust_tier != 'flagged_anomaly'
                     ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
                     LIMIT 50",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("dossier_signals", e))?;
            let signals: Vec<SignalSummaryOut> = sig_rows
                .into_iter()
                .map(|r| {
                    let score_x100: i64 = r.get(17);
                    let cit_c: i64 = r.get(21);
                    let org_c: i64 = r.get(22);
                    SignalSummaryOut {
                        id: r.get(0),
                        protocol_code: r.get(1),
                        territory_id: r.get(2),
                        territory_name: r.get(3),
                        facility_id: r.get(4),
                        policy_domain_code: r.get(5),
                        demand_nature: r.get(6),
                        federative_sphere: r.get(7),
                        primary_authority_unit_id: r.get(8),
                        primary_authority_name: r.get(9),
                        current_escalation_stage: r.get(10),
                        severity: r.get(11),
                        summary: r.get(12),
                        external_protocol_channel: r.get(13),
                        external_protocol_code: r.get(14),
                        location_verification_status: r.get(15),
                        trust_tier: r.get(16),
                        algedonic_score: (score_x100 as f64) / 100.0,
                        algedonic_score_x100: score_x100,
                        citizen_corroborations: cit_c,
                        org_corroborations: org_c,
                        created_at: r.get(18),
                        updated_at: r.get(19),
                        sla_due_at: r.get(20),
                    }
                })
                .collect();

            Ok(TerritoryDossierOut {
                territory,
                children,
                indicators,
                facilities_by_type,
                facilities,
                authorities,
                community_orgs,
                signals,
            })
        })
    }

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>> {
        let tid = territory_id.to_owned();
        Box::pin(async move {
            let client = self.client().await?;
            let terr_opt = client
                .query_opt("SELECT name FROM territories WHERE id = $1", &[&tid])
                .await
                .map_err(|e| pg_err("prov_terr", e))?;
            let Some(tr) = terr_opt else {
                return Err(StoreError::NotFound(format!("Território inexistente: {tid}")));
            };
            let terr_name: String = tr.get(0);
            let rows = client
                .query(
                    "SELECT territory_id, axis_code, source_code, source_label, status,
                            reference_year::BIGINT, records_count, source_url, payload_sha256, detail, checked_at
                     FROM territory_data_provenance
                     WHERE territory_id = $1
                     ORDER BY axis_code ASC, source_code ASC",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("prov_rows", e))?;
            let sources: Vec<DataProvenanceEntryOut> = rows
                .into_iter()
                .map(|r| DataProvenanceEntryOut {
                    territory_id: r.get(0),
                    axis_code: r.get(1),
                    source_code: r.get(2),
                    source_label: r.get(3),
                    status: r.get(4),
                    reference_year: r.get(5),
                    records_count: r.get(6),
                    source_url: r.get(7),
                    payload_sha256: r.get(8),
                    detail: r.get(9),
                    checked_at: r.get(10),
                })
                .collect();

            let axis_defs: &[(&str, &str)] = &[
                ("A", "Eixo A — Dinheiro Público Real (SICONFI, PNCP, QSA, Emendas)"),
                ("B", "Eixo B — Rede Física Real (CNES, INEP, SUAS, SIPIA, OSCs)"),
                ("C", "Eixo C — Socioeconômico e Resultados Reais (Censo 2022, IDEB, SNIS, SIM)"),
                ("D", "Eixo D — Representação Política Real (TSE 2022/2024 — 3 Esferas)"),
                ("E", "Eixo E — Geometria Oficial Intrabairro (IBGE Malhas/Bairros/Setores)"),
                ("F", "Eixo F — Canais Oficiais de Protocolo (Fala.BR/CGU, SIPIA, .gov.br)"),
            ];
            let axes_summary = axis_defs
                .iter()
                .map(|&(code, label)| {
                    let count_st = |st: &str| {
                        sources
                            .iter()
                            .filter(|s| s.axis_code == code && s.status == st)
                            .count()
                    };
                    AxisProvenanceSummary {
                        axis_code: String::from(code),
                        axis_label: String::from(label),
                        ingested: count_st("ingested"),
                        measured_zero: count_st("measured_zero"),
                        inapplicable: count_st("inapplicable"),
                        entity_omissions_verified: count_st("entity_omission_verified"),
                        pending_connectors: count_st("connector_pending"),
                        unavailable: count_st("source_unavailable"),
                    }
                })
                .collect();

            let total_st = |st: &str| sources.iter().filter(|s| s.status == st).count();
            Ok(TerritoryProvenanceReportOut {
                territory_id: tid,
                territory_name: terr_name,
                zero_synthetic_policy: true,
                total_sources: sources.len(),
                ingested_sources: total_st("ingested"),
                measured_zero_sources: total_st("measured_zero"),
                inapplicable_sources: total_st("inapplicable"),
                entity_omissions_verified: total_st("entity_omission_verified"),
                pending_connectors: total_st("connector_pending"),
                unavailable_sources: total_st("source_unavailable"),
                axes_summary,
                sources,
            })
        })
    }

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let tid = territory_id.to_owned();
        Box::pin(async move {
            if self.read_only {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from("Escrita recusada em réplica somente-leitura."),
                });
            }
            let client = self.client().await?;
            pg_refresh_territory_stoch_snapshot(&client, &tid).await
        })
    }

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(async move {
            if self.read_only {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from("Escrita recusada em réplica somente-leitura."),
                });
            }
            let client = self.client().await?;
            let mut sql =
                String::from("SELECT id FROM territories WHERE level = 'municipality' ORDER BY id ASC");
            if let Some(lim) = limit {
                sql.push_str(&format!(" LIMIT {}", lim.max(1)));
            }
            let rows = client
                .query(&sql, &[])
                .await
                .map_err(|e| pg_err("snap_all", e))?;
            let mut updated = 0usize;
            for r in rows {
                let id: String = r.get(0);
                pg_refresh_territory_stoch_snapshot(&client, &id).await?;
                updated += 1;
            }
            Ok(updated)
        })
    }

    fn list_reputation_rankings<'a>(
        &'a self,
        entity_type: &'a str,
        query: Option<&'a str>,
        territory_scope_id: Option<&'a str>,
        limit: usize,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>> {
        let et = entity_type.to_owned();
        let q_opt = query.map(str::to_owned);
        let scope_opt = territory_scope_id.map(str::to_owned);
        Box::pin(async move {
            if !matches!(
                et.as_str(),
                "authority" | "facility" | "territory" | "mandate" | "contractor"
            ) {
                return Err(StoreError::BadRequest(String::from(
                    "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
                )));
            }
            let client = self.client().await?;
            let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
            let now_str = utc_now_iso();
            let q_like = q_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("%{}%", s.to_lowercase()));
            let scope_id_opt = scope_opt.as_deref().map(str::trim).filter(|s| !s.is_empty());

            let mut items = Vec::new();
            if et == "territory" {
                let lim_i64 = (limit.max(1) * 2) as i64;
                let snap_rows = if let Some(ql) = &q_like {
                    client
                        .query(
                            "SELECT territory_id, territory_name, territory_level
                             FROM territory_stoch_snapshots
                             WHERE LOWER(territory_name) LIKE $1
                             ORDER BY critical_vital_alert DESC, opacity_alert DESC,
                                      CASE WHEN official_score_ppm IS NULL THEN 1 ELSE 0 END ASC,
                                      official_score_ppm ASC, territory_name ASC
                             LIMIT $2",
                            &[ql, &lim_i64],
                        )
                        .await
                        .map_err(|e| pg_err("rank_snap_q", e))?
                } else {
                    client
                        .query(
                            "SELECT territory_id, territory_name, territory_level
                             FROM territory_stoch_snapshots
                             ORDER BY critical_vital_alert DESC, opacity_alert DESC,
                                      CASE WHEN official_score_ppm IS NULL THEN 1 ELSE 0 END ASC,
                                      official_score_ppm ASC, territory_name ASC
                             LIMIT $1",
                            &[&lim_i64],
                        )
                        .await
                        .map_err(|e| pg_err("rank_snap", e))?
                };
                let rows: Vec<(String, String, String)> = if !snap_rows.is_empty() {
                    snap_rows
                        .into_iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .collect()
                } else {
                    let mut fallback_rows = client
                        .query(
                            "SELECT id, name, level
                             FROM territories
                             WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')
                             ORDER BY name ASC LIMIT 250",
                            &[],
                        )
                        .await
                        .map_err(|e| pg_err("rank_terr_fb", e))?;
                    if let Some(ql) = &q_like {
                        let q_pat = ql.trim_matches('%');
                        fallback_rows.retain(|r| {
                            r.get::<_, String>(1).to_lowercase().contains(q_pat)
                        });
                    }
                    fallback_rows
                        .into_iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .collect()
                };
                for (id, name, level) in rows {
                    if let Some(scope_id) = scope_id_opt {
                        let anc = pg_get_territory_ancestry(&client, &id).await.unwrap_or_default();
                        if !anc.iter().any(|a| a == scope_id) && id != scope_id {
                            continue;
                        }
                    }
                    let sids = pg_signal_ids_for_entity(&client, "territory", &id).await?;
                    let m = pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None).await?;
                    let load = pg_evaluate_structural_load(&client, Some(&id)).await?;
                    let outcome = pg_evaluate_official_outcome_index(&client, Some(&id)).await?;
                    let rep: ReputationMetricsOut = m.into();
                    let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                    items.push(ReputationRankingItemOut {
                        entity_type: String::from("territory"),
                        entity_id: id.clone(),
                        name,
                        subtitle: level,
                        territory_id: Some(id),
                        reputation: rep,
                        structural_load: load,
                        official_outcome_index: outcome,
                        disclosure_level1_packed_byte: packed,
                    });
                }
            } else if et == "authority" {
                let mut rows = client
                    .query(
                        "SELECT u.id, u.name, u.branch, u.unit_kind, u.scope_level,
                                (SELECT at.territory_id FROM authority_territories at WHERE at.authority_unit_id = u.id LIMIT 1)
                         FROM authority_units u
                         WHERE u.active = 1 AND u.can_receive_direct_dispatch = 1
                         ORDER BY u.name ASC LIMIT 250",
                        &[],
                    )
                    .await
                    .map_err(|e| pg_err("rank_auth", e))?;
                if let Some(ql) = &q_like {
                    let pat = ql.trim_matches('%');
                    rows.retain(|r| r.get::<_, String>(1).to_lowercase().contains(pat));
                }
                for r in rows {
                    let id: String = r.get(0);
                    let name: String = r.get(1);
                    let branch: String = r.get(2);
                    let kind: String = r.get(3);
                    let scope: String = r.get(4);
                    let pterr: Option<String> = r.get(5);
                    let sids = pg_signal_ids_for_entity(&client, "authority", &id).await?;
                    let m = pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, Some(&id)).await?;
                    let load = pg_evaluate_structural_load(&client, pterr.as_deref()).await?;
                    let outcome = pg_evaluate_official_outcome_index(&client, pterr.as_deref()).await?;
                    let rep: ReputationMetricsOut = m.into();
                    let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                    items.push(ReputationRankingItemOut {
                        entity_type: String::from("authority"),
                        entity_id: id,
                        name,
                        subtitle: format!("{branch} · {kind} · {scope}"),
                        territory_id: pterr,
                        reputation: rep,
                        structural_load: load,
                        official_outcome_index: outcome,
                        disclosure_level1_packed_byte: packed,
                    });
                }
            } else if et == "facility" {
                let mut rows = client
                    .query(
                        "SELECT f.id, f.name, f.facility_type, f.managing_sphere, f.territory_id, t.name
                         FROM public_facilities f
                         LEFT JOIN territories t ON t.id = f.territory_id
                         ORDER BY f.name ASC LIMIT 250",
                        &[],
                    )
                    .await
                    .map_err(|e| pg_err("rank_fac", e))?;
                if let Some(ql) = &q_like {
                    let pat = ql.trim_matches('%');
                    rows.retain(|r| r.get::<_, String>(1).to_lowercase().contains(pat));
                }
                for r in rows {
                    let id: String = r.get(0);
                    let name: String = r.get(1);
                    let ftype: String = r.get(2);
                    let sphere: String = r.get(3);
                    let tid: String = r.get(4);
                    let tname: Option<String> = r.get(5);
                    let sids = pg_signal_ids_for_entity(&client, "facility", &id).await?;
                    let m = pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None).await?;
                    let load = pg_evaluate_structural_load(&client, Some(&tid)).await?;
                    let loc = tname.unwrap_or_else(|| tid.clone());
                    let rep: ReputationMetricsOut = m.into();
                    let packed = compute_level1_cue_from_profile(&rep, None).pack();
                    items.push(ReputationRankingItemOut {
                        entity_type: String::from("facility"),
                        entity_id: id,
                        name,
                        subtitle: format!("{ftype} ({sphere}) · {loc}"),
                        territory_id: Some(tid),
                        reputation: rep,
                        structural_load: load,
                        official_outcome_index: None,
                        disclosure_level1_packed_byte: packed,
                    });
                }
            }
            items.truncate(limit);
            Ok(items)
        })
    }

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>> {
        let et = entity_type.to_owned();
        let eid = entity_id.to_owned();
        Box::pin(async move {
            if !matches!(
                et.as_str(),
                "authority" | "facility" | "territory" | "mandate" | "contractor"
            ) {
                return Err(StoreError::BadRequest(String::from(
                    "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
                )));
            }
            let client = self.client().await?;
            let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
            let now_str = utc_now_iso();

            let (name, subtitle, territory_id, related): (String, String, Option<String>, Value) =
                match et.as_str() {
                    "territory" => {
                        let row = client
                            .query_opt(
                                "SELECT name, level, ibge_code FROM territories WHERE id = $1",
                                &[&eid],
                            )
                            .await
                            .map_err(|e| pg_err("prof_terr", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Território inexistente: {eid}"
                            )));
                        };
                        let tname: String = r.get(0);
                        let level: String = r.get(1);
                        let ibge: Option<String> = r.get(2);
                        (
                            tname,
                            level,
                            Some(eid.clone()),
                            json!({ "ibge_code": ibge, "top_tse_mandates": [] }),
                        )
                    }
                    "authority" => {
                        let row = client
                            .query_opt(
                                "SELECT name, branch, unit_kind, scope_level,
                                        (SELECT at.territory_id FROM authority_territories at WHERE at.authority_unit_id = authority_units.id LIMIT 1)
                                 FROM authority_units WHERE id = $1",
                                &[&eid],
                            )
                            .await
                            .map_err(|e| pg_err("prof_auth", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Autoridade inexistente: {eid}"
                            )));
                        };
                        let aname: String = r.get(0);
                        let branch: String = r.get(1);
                        let kind: String = r.get(2);
                        let scope: String = r.get(3);
                        let pterr: Option<String> = r.get(4);
                        (
                            aname,
                            format!("{branch} · {kind} · {scope}"),
                            pterr,
                            json!({}),
                        )
                    }
                    "facility" => {
                        let row = client
                            .query_opt(
                                "SELECT f.name, f.facility_type, f.managing_sphere, f.territory_id, t.name
                                 FROM public_facilities f
                                 LEFT JOIN territories t ON t.id = f.territory_id
                                 WHERE f.id = $1",
                                &[&eid],
                            )
                            .await
                            .map_err(|e| pg_err("prof_fac", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Equipamento inexistente: {eid}"
                            )));
                        };
                        let fname: String = r.get(0);
                        let ftype: String = r.get(1);
                        let sphere: String = r.get(2);
                        let tid: String = r.get(3);
                        let tname: Option<String> = r.get(4);
                        let loc = tname.unwrap_or_else(|| tid.clone());
                        (
                            fname,
                            format!("{ftype} ({sphere}) · {loc}"),
                            Some(tid),
                            json!({}),
                        )
                    }
                    other => (
                        eid.clone(),
                        other.to_owned(),
                        None,
                        json!({}),
                    ),
                };

            let sids = pg_signal_ids_for_entity(&client, &et, &eid).await?;
            let auth_filter = (et == "authority").then_some(eid.as_str());
            let rep: ReputationMetricsOut = pg_compute_metrics_for_signals(
                &client,
                &sids,
                &now_str,
                mq,
                true,
                auth_filter,
            )
            .await?
            .into();
            let load = pg_evaluate_structural_load(&client, territory_id.as_deref()).await?;
            let oi = if matches!(et.as_str(), "territory" | "authority") {
                pg_evaluate_official_outcome_index(&client, territory_id.as_deref()).await?
            } else {
                None
            };

            Ok(ReputationProfileOut {
                entity_type: et,
                entity_id: eid,
                name,
                subtitle,
                territory_id,
                reputation: rep,
                structural_load: load,
                official_outcome_index: oi,
                related,
                recent_signals: Vec::new(),
            })
        })
    }
}

impl LedgerStorePort for PostgresCivicStore {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_verify_incremental_from_checkpoint(&client).await
        })
    }

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_verify_full_chain(&client).await
        })
    }

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_latest_checkpoint(&client).await
        })
    }

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>> {
        Box::pin(async move {
            let client = self.client().await?;
            let cp_opt = client
                .query_opt(
                    "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            external_anchor_ref, signature_scheme, signature_hex, created_at
                     FROM ledger_checkpoints
                     WHERE id = $1",
                    &[&checkpoint_id],
                )
                .await
                .map_err(|e| pg_err("proof_cp", e))?;
            let Some(cpr) = cp_opt else {
                return Err(StoreError::NotFound(format!(
                    "Checkpoint #{checkpoint_id} não encontrado."
                )));
            };
            let cp = LedgerCheckpointOut {
                id: cpr.get(0),
                seq_start: cpr.get(1),
                seq_end: cpr.get(2),
                entry_count: cpr.get(3),
                merkle_root: cpr.get(4),
                last_entry_hash: cpr.get(5),
                external_anchor_ref: cpr.get(6),
                signature_scheme: cpr.get(7),
                signature_hex: cpr.get(8),
                created_at: cpr.get(9),
            };

            let expected_prev = if cp.seq_start <= 1 {
                String::from(GENESIS_HASH)
            } else {
                client
                    .query_opt(
                        "SELECT entry_hash FROM audit_ledger WHERE seq = $1",
                        &[&(cp.seq_start - 1)],
                    )
                    .await
                    .map_err(|e| pg_err("proof_prev", e))?
                    .map(|r| r.get::<_, String>(0))
                    .unwrap_or_default()
            };

            let entry_rows = client
                .query(
                    "SELECT seq, event_type, entity_id, payload_json,
                            payload_hash, prev_hash, entry_hash, created_at
                     FROM audit_ledger
                     WHERE seq BETWEEN $1 AND $2
                     ORDER BY seq ASC",
                    &[&cp.seq_start, &cp.seq_end],
                )
                .await
                .map_err(|e| pg_err("proof_entries", e))?;
            let entries: Vec<LedgerEntryOut> = entry_rows
                .into_iter()
                .map(|r| LedgerEntryOut {
                    seq: r.get(0),
                    event_type: r.get(1),
                    entity_id: r.get(2),
                    payload_json: r.get(3),
                    payload_hash: r.get(4),
                    prev_hash: r.get(5),
                    entry_hash: r.get(6),
                    created_at: r.get(7),
                })
                .collect();

            let leaf_hashes: Vec<String> = entries.iter().map(|e| e.entry_hash.clone()).collect();
            let merkle_root_matches =
                compute_merkle_root(&leaf_hashes).as_deref() == Some(cp.merkle_root.as_str());
            let records: Vec<LedgerRecord> = entries
                .iter()
                .map(|e| LedgerRecord {
                    seq: e.seq,
                    event_type: e.event_type.clone(),
                    entity_id: e.entity_id.clone(),
                    payload_json: e.payload_json.clone(),
                    payload_hash: e.payload_hash.clone(),
                    prev_hash: e.prev_hash.clone(),
                    entry_hash: e.entry_hash.clone(),
                    created_at: e.created_at.clone(),
                })
                .collect();
            let chain_valid = !expected_prev.is_empty()
                && records.len() as i64 == cp.entry_count
                && verify_records_from(&records, cp.seq_start, &expected_prev).valid;

            Ok(CheckpointProofBundle {
                checkpoint: cp,
                leaf_hashes,
                entries,
                merkle_root_matches,
                chain_valid,
            })
        })
    }
}

impl CapitalStorePort for PostgresCivicStore {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>> {
        let et_opt = entity_type.filter(|s| !s.trim().is_empty()).map(str::to_owned);
        let eid_opt = entity_id.filter(|s| !s.trim().is_empty()).map(str::to_owned);
        let tid_opt = territory_id.filter(|s| !s.trim().is_empty()).map(str::to_owned);
        Box::pin(async move {
            let client = self.client().await?;
            let mut rows = client
                .query(
                    "SELECT id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref,
                            certificate_json, payload_sha256, created_at
                     FROM equivocation_certificates
                     ORDER BY created_at DESC, id ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("eq_certs", e))?;
            if let Some(ref et) = et_opt {
                rows.retain(|r| r.get::<_, String>(1) == *et);
            }
            if let Some(ref eid) = eid_opt {
                rows.retain(|r| r.get::<_, String>(2) == *eid);
            }
            if let Some(ref tid) = tid_opt {
                rows.retain(|r| r.get::<_, String>(3) == *tid);
            }
            Ok(rows
                .into_iter()
                .map(|r| EquivocationCertificateOut {
                    id: r.get(0),
                    entity_type: r.get(1),
                    entity_id: r.get(2),
                    territory_id: r.get(3),
                    claim_a_ref: r.get(4),
                    claim_b_ref: r.get(5),
                    certificate_json: r.get(6),
                    payload_sha256: r.get(7),
                    created_at: r.get(8),
                })
                .collect())
        })
    }
}

impl RehabGovernancePort for PostgresCivicStore {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        Box::pin(async move {
            let client = self.client().await?;
            let (lattice, _logs, vigil_ticks, updated_at) =
                pg_load_and_replay_rehab(&client, &oid).await?;
            let phase = lattice.phase();
            Ok(OscRehabStateOut {
                org_id: oid,
                generation: lattice.generation(),
                phase: String::from(phase_to_str(phase)),
                has_witness_power: phase.has_witness_power(),
                conductance_cap_millionths: phase.conductance_cap_millionths(),
                attested_fraud_count: lattice.attested_fraud_count(),
                vigil_ticks,
                updated_at,
            })
        })
    }

    fn vote_osc_quarantine<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        fraud_digest_hex: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        let vid = voter_org_id.to_owned();
        let digest_raw = fraud_digest_hex.to_owned();
        Box::pin(async move {
            if self.read_only {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from("Escrita recusada em réplica somente-leitura."),
                });
            }
            if oid == vid {
                return Err(StoreError::Conflict(String::from(
                    "Auto-atestação proibida no RehabLattice.",
                )));
            }
            let policy = default_osc_rehab_policy();
            let digest = decode_hex32(&digest_raw, "fraud_digest_hex")?;
            let mut client = self.client().await?;

            // Verifica se voter_org_id é OSC verificada e ativa
            if is_synthetic_community_org(&vid) {
                return Err(StoreError::BadRequest(String::from(
                    "Organizações sintéticas não possuem poder testemunhal no Capiba.",
                )));
            }
            let vstatus = client
                .query_opt(
                    "SELECT verification_status FROM community_orgs WHERE id = $1",
                    &[&vid],
                )
                .await
                .map_err(|e| pg_err("voter_org", e))?;
            if vstatus.map(|r| r.get::<_, String>(0)).as_deref() != Some("verified") {
                return Err(StoreError::BadRequest(String::from(
                    "Apenas organizações populares reais verificadas possuem poder testemunhal.",
                )));
            }

            let (mut lattice, mut logs, vigil_ticks, _) =
                pg_load_and_replay_rehab(&client, &oid).await?;
            let voter_id = sha256(vid.as_bytes());
            let quarantined = lattice
                .vote_quarantine_verified(&policy, voter_id, ExilePhase::Active, digest)
                .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice: {e:?}")))?;
            logs.push(StoredRehabLogEntry {
                kind: String::from("quarantine"),
                voter_id_hex: hex::encode(voter_id),
                fraud_digest_hex: Some(hex::encode(digest)),
                vigil_ticks,
            });
            let now_str = utc_now_iso();
            let subject_hex = hex::encode(lattice.subject_id());
            let phase_str = phase_to_str(lattice.phase());
            let logs_json = serde_json::to_string(&logs)?;
            let fraud_digests: Vec<String> = logs
                .iter()
                .filter_map(|e| e.fraud_digest_hex.clone())
                .collect();
            let fraud_digests_json = serde_json::to_string(&fraud_digests)?;
            let gen_i64 = lattice.generation() as i64;
            let ticks_i64 = vigil_ticks as i64;

            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("rehab_tx", e))?;
            tx.execute(
                "INSERT INTO community_org_rehab_states (
                    org_id, subject_id_hex, generation, phase,
                    attested_fraud_logs_json, fraud_votes_json, rehab_votes_json,
                    vigil_ticks, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, '[]', $7, $8)
                 ON CONFLICT(org_id) DO UPDATE SET
                    generation = excluded.generation,
                    phase = excluded.phase,
                    attested_fraud_logs_json = excluded.attested_fraud_logs_json,
                    fraud_votes_json = excluded.fraud_votes_json,
                    vigil_ticks = excluded.vigil_ticks,
                    updated_at = excluded.updated_at",
                &[
                    &oid,
                    &subject_hex,
                    &gen_i64,
                    &phase_str,
                    &fraud_digests_json,
                    &logs_json,
                    &ticks_i64,
                    &now_str,
                ],
            )
            .await
            .map_err(|e| pg_err("rehab_upsert", e))?;
            let next_verif = if lattice.phase() == ExilePhase::Active {
                "verified"
            } else {
                "suspended"
            };
            tx.execute(
                "UPDATE community_orgs SET verification_status = $1 WHERE id = $2",
                &[&next_verif, &oid],
            )
            .await
            .map_err(|e| pg_err("rehab_org_upd", e))?;
            tx.commit().await.map_err(|e| pg_err("rehab_commit", e))?;

            drop(client);
            let _ = self
                .append_ledger_event(
                    "osc_quarantine_voted",
                    &oid,
                    &json!({
                        "org_id": oid,
                        "voter_org_id": vid,
                        "fraud_digest_hex": hex::encode(digest),
                        "quarantined_now": quarantined,
                        "generation": lattice.generation(),
                        "phase": phase_str,
                    }),
                    Some(&now_str),
                )
                .await?;

            let phase = lattice.phase();
            Ok(OscRehabStateOut {
                org_id: oid,
                generation: lattice.generation(),
                phase: String::from(phase_to_str(phase)),
                has_witness_power: phase.has_witness_power(),
                conductance_cap_millionths: phase.conductance_cap_millionths(),
                attested_fraud_count: lattice.attested_fraud_count(),
                vigil_ticks,
                updated_at: now_str,
            })
        })
    }
}

impl CivicOltpStore for PostgresCivicStore {
    fn backend_kind(&self) -> OltpBackendKind {
        OltpBackendKind::PostgresMvcc
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let ver = pg_verify_incremental_from_checkpoint(&client).await?;
            let catalog_cnt: i64 = client
                .query_one("SELECT COUNT(*)::BIGINT FROM municipalities_catalog", &[])
                .await
                .map_err(|e| pg_err("health_cat", e))?
                .get(0);
            let active_mun_cnt: i64 = client
                .query_one(
                    "SELECT COUNT(*)::BIGINT FROM territories m
                     WHERE m.level = 'municipality'
                       AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)",
                    &[],
                )
                .await
                .map_err(|e| pg_err("health_active", e))?
                .get(0);
            Ok(OltpHealthOut {
                backend: OltpBackendKind::PostgresMvcc,
                ledger_valid: ver.valid,
                ledger_entries: ver.checked_entries,
                ledger_delta_checked: ver.delta_checked_entries,
                ledger_verify_mode: ver.verify_mode,
                ledger_error: ver.error,
                municipalities_catalog_count: catalog_cnt,
                active_municipalities_count: active_mun_cnt,
            })
        })
    }

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>> {
        Box::pin(async move {
            let client = self.client().await?;
            let clamped_limit = limit.clamp(1, 5_000);
            let fetch_limit = i64::try_from(clamped_limit + 1).unwrap_or(5_001);
            let rows = client
                .query(
                    "SELECT seq, event_type, entity_id, payload_json,
                            payload_hash, prev_hash, entry_hash, created_at
                     FROM audit_ledger
                     WHERE seq > $1
                     ORDER BY seq ASC
                     LIMIT $2",
                    &[&last_exported_seq, &fetch_limit],
                )
                .await
                .map_err(|e| pg_err("cdc_export", e))?;
            let mut entries: Vec<LedgerEntryOut> = rows
                .into_iter()
                .map(|r| LedgerEntryOut {
                    seq: r.get(0),
                    event_type: r.get(1),
                    entity_id: r.get(2),
                    payload_json: r.get(3),
                    payload_hash: r.get(4),
                    prev_hash: r.get(5),
                    entry_hash: r.get(6),
                    created_at: r.get(7),
                })
                .collect();
            let has_more = entries.len() > clamped_limit;
            if has_more {
                entries.truncate(clamped_limit);
            }
            let last_seq = entries.last().map(|e| e.seq).unwrap_or(last_exported_seq);
            Ok(PublicCdcBatch {
                entries,
                last_seq,
                has_more,
            })
        })
    }
}

#[derive(Clone)]
pub struct PostgresIdentityStore {
    identity_pool: Pool,
    civic_store: PostgresCivicStore,
}

impl PostgresIdentityStore {
    pub fn connect(identity_database_url: &str, civic_store: PostgresCivicStore) -> StoreResult<Self> {
        let identity_pool = build_pg_pool(identity_database_url)?;
        Ok(Self {
            identity_pool,
            civic_store,
        })
    }

    pub async fn init_identity_schema(&self) -> StoreResult<()> {
        let client = self
            .identity_pool
            .get()
            .await
            .map_err(|e| pg_err("id_pool", e))?;
        client
            .batch_execute(POSTGRES_IDENTITY_SCHEMA_SQL)
            .await
            .map_err(|e| pg_err("init_id_schema", e))?;
        Ok(())
    }
}

fn row_to_pg_account(r: &tokio_postgres::Row) -> CitizenAccount {
    let email_v: i32 = r.get("email_verified");
    let two_fa: i32 = r.get("two_factor_email_enabled");
    CitizenAccount {
        id: r.get("id"),
        cpf_masked: r.get("cpf_masked"),
        display_name: r.get("display_name"),
        email: r.get("email"),
        email_masked: r.get("email_masked"),
        email_verified: email_v != 0,
        two_factor_email_enabled: two_fa != 0,
        govbr_sub: r.get("govbr_sub"),
        govbr_level: r.get("govbr_level"),
        govbr_linked_at: r.get("govbr_linked_at"),
        housing_status: r.get("housing_status"),
        cep: r.get("cep"),
        address_neighborhood: r.get("address_neighborhood"),
        address_city: r.get("address_city"),
        address_state: r.get("address_state"),
        reference_facility_id: r.get("reference_facility_id"),
        home_territory_id: r.get("home_territory_id"),
        home_rpa_id: r.get("home_rpa_id"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

impl IdentityVaultStore for PostgresIdentityStore {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>> {
        let tok = raw_token.to_owned();
        Box::pin(async move {
            if tok.is_empty() {
                return Ok(None);
            }
            let client = self
                .identity_pool
                .get()
                .await
                .map_err(|e| pg_err("id_pool_auth", e))?;
            let now_str = utc_now_iso();
            let token_hash = sha256_hex(tok.as_bytes());
            let row = client
                .query_opt(
                    "SELECT ca.*
                     FROM citizen_sessions cs
                     JOIN citizen_accounts ca ON ca.id = cs.account_id
                     WHERE cs.token_hash = $1 AND cs.expires_at > $2",
                    &[&token_hash, &now_str],
                )
                .await
                .map_err(|e| pg_err("id_auth_tok", e))?;
            Ok(row.as_ref().map(row_to_pg_account))
        })
    }

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>> {
        let acc = account.clone();
        let target = target_territory_id.to_owned();
        Box::pin(async move {
            let target_anc = self.civic_store.get_territory_ancestry_pg(&target).await?;
            let home_anc = self
                .civic_store
                .get_territory_ancestry_pg(&acc.home_territory_id)
                .await?;
            let home_anchor = acc
                .home_rpa_id
                .as_deref()
                .unwrap_or(&acc.home_territory_id);

            if home_anc.iter().any(|t| t == &target)
                || target_anc
                    .iter()
                    .any(|t| t == home_anchor || t == &acc.home_territory_id)
            {
                return Ok(EligibilityResult {
                    allowed: true,
                    relation: "resident",
                    matched_territory_id: Some(String::from(home_anchor)),
                    reason: String::from("Território coberto pelo seu vínculo residencial/base."),
                });
            }

            let id_client = self
                .identity_pool
                .get()
                .await
                .map_err(|e| pg_err("id_pool_elig", e))?;
            let now_str = utc_now_iso();
            let stays = id_client
                .query(
                    "SELECT territory_id, rpa_id, stay_reason
                     FROM citizen_temporary_stays
                     WHERE account_id = $1 AND active = 1 AND expires_at > $2
                     ORDER BY created_at DESC",
                    &[&acc.id, &now_str],
                )
                .await
                .map_err(|e| pg_err("id_stays", e))?;

            for sr in stays {
                let stay_tid: String = sr.get(0);
                let stay_rpa: Option<String> = sr.get(1);
                let stay_reason: String = sr.get(2);
                let stay_anchor = stay_rpa.as_deref().unwrap_or(&stay_tid);
                let stay_anc = self
                    .civic_store
                    .get_territory_ancestry_pg(&stay_tid)
                    .await
                    .unwrap_or_default();
                if stay_anc.iter().any(|t| t == &target)
                    || target_anc
                        .iter()
                        .any(|t| t == stay_anchor || t == &stay_tid)
                {
                    return Ok(EligibilityResult {
                        allowed: true,
                        relation: "temporary_stay",
                        matched_territory_id: Some(String::from(stay_anchor)),
                        reason: format!(
                            "Autorizado por estadia temporária ativa ({}).",
                            stay_reason_label(&stay_reason)
                        ),
                    });
                }
            }

            Ok(EligibilityResult {
                allowed: false,
                relation: "denied",
                matched_territory_id: None,
                reason: format!(
                    "Seu vínculo base habilita a região '{home_anchor}'. Declare estadia temporária ou confirme via GPS."
                ),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{ConformanceFixtureIds, run_oltp_conformance_suite};

    #[test]
    fn postgres_schemas_preserve_pii_segregation_and_immutability_triggers() {
        assert!(POSTGRES_SCHEMA_SQL.contains("BIGSERIAL PRIMARY KEY"));
        assert!(POSTGRES_SCHEMA_SQL.contains("capiba_audit_ledger_immutable"));
        assert!(POSTGRES_SCHEMA_SQL.contains("capiba_no_delete_legal_authority_target"));
        assert!(!POSTGRES_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_accounts"));
        assert!(!POSTGRES_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_sessions"));

        assert!(POSTGRES_IDENTITY_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_accounts"));
        assert!(POSTGRES_IDENTITY_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_sessions"));
        assert!(!POSTGRES_IDENTITY_SCHEMA_SQL.contains("audit_ledger"));
    }

    #[tokio::test]
    async fn postgres_civic_store_and_identity_store_pass_oltp_conformance_suite() {
        let Ok(pg_url) = std::env::var("CAPIBA_TEST_POSTGRES_URL") else {
            return;
        };
        let store = PostgresCivicStore::connect(&pg_url, false).expect("connect pg civic");
        store.init_schema().await.expect("init pg schema");

        let client = store.client().await.expect("pg client");
        client
            .batch_execute(
                "TRUNCATE TABLE community_org_rehab_states, community_orgs, territory_stoch_snapshots,
                 territory_indicators, budget_execution_loa, ledger_checkpoints, audit_ledger, territories RESTART IDENTITY CASCADE;",
            )
            .await
            .expect("truncate pg test");

        client
            .batch_execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br-ba-salvador', NULL, 'municipality', 'Salvador', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
                 INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                    ('org-a', 'Coletivo A', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z'),
                    ('org-b', 'Coletivo B', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z');",
            )
            .await
            .expect("seed pg civic");
        drop(client);

        let kp = HybridKeypair::from_seed_material("pg-conformance-seed").expect("kp");
        store
            .append_ledger_event("ev_1", "e1", &json!({"n": 1}), None)
            .await
            .expect("ev1");
        store
            .append_ledger_event("ev_2", "e2", &json!({"n": 2}), None)
            .await
            .expect("ev2");
        let cp = store
            .create_signed_checkpoint(Some("pg-conf-1"), Some(&kp), None)
            .await
            .expect("cp");
        store
            .append_ledger_event("ev_3", "e3", &json!({"n": 3}), None)
            .await
            .expect("ev3");

        run_oltp_conformance_suite(
            &store,
            &ConformanceFixtureIds {
                checkpoint_id: cp.id,
                total_ledger_entries: 3,
                codd_unknown_territory_id: String::from("br-ba-salvador"),
                codd_unknown_territory_name: String::from("Salvador"),
                osc_org_id: String::from("org-a"),
                voter_org_id: String::from("org-b"),
            },
        )
        .await
        .expect("pg conformance suite");

        let health = store.health_check().await.expect("health");
        assert_eq!(health.backend, OltpBackendKind::PostgresMvcc);

        if let Ok(id_url) = std::env::var("CAPIBA_TEST_IDENTITY_POSTGRES_URL") {
            let id_store =
                PostgresIdentityStore::connect(&id_url, store.clone()).expect("connect id pg");
            id_store.init_identity_schema().await.expect("init id schema");
            let id_client = id_store.identity_pool.get().await.expect("id client");
            id_client
                .batch_execute("TRUNCATE TABLE citizen_sessions, citizen_accounts CASCADE;")
                .await
                .expect("truncate id");
            let tok = "pg-test-bearer-token-123";
            let tok_hash = sha256_hex(tok.as_bytes());
            id_client
                .execute(
                    "INSERT INTO citizen_accounts (
                        id, cpf_hash, cpf_masked, display_name, password_hash,
                        housing_status, address_neighborhood, home_territory_id, created_at, updated_at
                     ) VALUES ('acc-pg-1', 'h1', '***.111.222-**', 'Cidadã PG', 'pw', 'fixed_residence', 'Centro', 'br-ba-salvador', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                    &[],
                )
                .await
                .expect("ins account");
            id_client
                .execute(
                    "INSERT INTO citizen_sessions (token_hash, account_id, created_at, expires_at)
                     VALUES ($1, 'acc-pg-1', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z')",
                    &[&tok_hash],
                )
                .await
                .expect("ins sess");
            drop(id_client);

            let acc = id_store
                .authenticate_token(tok)
                .await
                .expect("auth tok")
                .expect("some acc");
            assert_eq!(acc.id, "acc-pg-1");
            let elig = id_store
                .check_territory_eligibility(&acc, "br-ba-salvador")
                .await
                .expect("elig");
            assert!(elig.allowed);
            assert_eq!(elig.relation, "resident");
        }
    }
}
