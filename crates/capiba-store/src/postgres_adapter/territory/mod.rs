//! PostgreSQL territory store adapter: core queries, indicators, provenance, and geo verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::geo::{
    LocationVerificationStatus, MAX_ACCEPTABLE_ACCURACY_M, MUNICIPALITY_MAX_RADIUS_M,
    RawDeviceCoords, level_match_radius_meters,
};
use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, ReputationInput, ReputationMetrics,
    SusCirHospitalContext, TemporalDeltas, compute_anti_shadow_reputation,
};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

use crate::comparison_repo::{
    DidThreeLevelResult, MunicipalityComparisonItem, StateOverviewOut,
};
use crate::error::{StoreError, StoreResult};
use crate::geo_repo::{
    CatalogCityMatch, DeviceLocationResolution, LocationVerification, NearestPlace,
    coarse_envelope_deg, f64_to_micro,
};
use crate::ledger_repo::utc_now_iso;
use crate::notifications_repo::{NewAlgedonicNotification, PreviousProvenanceSnapshot};
use crate::official_index::{
    LatestLoaSummary, OFFICIAL_INDICATOR_KEYS, OfficialBundleInputs, OfficialOutcomeBundle,
    OfficialOutcomeIndexOut, ProvenanceCounts, RawIndicatorValue, SourceProvenanceInfo,
    UfMortalityPeersMap, assemble_official_outcome_bundle_with_cir, effective_loa_row_execution,
    extract_mortality_multiyear_series, select_peer_mortality_prior_x100,
    summarize_loa_execution_rows,
};
use crate::ports::{
    BoxFuture, OutboxSignerContext, RegisterOfficialChannelInput, RegisterOfficialChannelOut,
    ResolvedMunicipalityOut, TerritoryStorePort,
};
use crate::reputation_repo::{
    MandateAttributionBreakdown, MetricTimeWindow, ReputationMetricsOut,
    ReputationProfileOut, ReputationRankingItemOut, StructuralLoadOut,
    aggregate_reputation_inputs_with_created, assemble_structural_load, classify_mandate_signals,
    compute_ipca_factor_ppm, compute_level1_cue_from_profile, compute_temporal_deltas_from_rows,
};
use crate::territory_repo::{
    AuthorityUnitOut, AxisProvenanceSummary, CatalogMunicipalityOut, CommunityOrgOut,
    ContractedSubjectGroup, ContractedSubjectItemOut, ContractedSubjectsForTerritoryOut,
    DataProvenanceEntryOut, MunicipalitySummaryOut, PolicyDomainOut, PublicFacilityOut,
    TerritoryDossierOut, TerritoryOut, TerritoryProvenanceReportOut, TopMandateOut,
    assemble_contracted_subjects_out, classify_contract_subject_group, is_synthetic_community_org,
};

use super::vault_notif_fed::pg_record_algedonic_notification;
use super::{PostgresCivicStore, parse_json_obj, pg_err};

pub(crate) const PG_TERRITORY_SUBTREE_SQL: &str = "WITH RECURSIVE territory_subtree(id, depth) AS (
    SELECT id, 0 FROM territories WHERE id = $1
    UNION ALL
    SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
) SELECT id FROM territory_subtree";

pub(crate) const PG_TERRITORY_ANCESTRY_SQL: &str = "WITH RECURSIVE territory_ancestry(id, parent_id, depth) AS (
    SELECT id, parent_id, 0 FROM territories WHERE id = $1
    UNION ALL
    SELECT t.id, t.parent_id, a.depth + 1
    FROM territories t
    JOIN territory_ancestry a ON t.id = a.parent_id
    WHERE a.depth < 16
) SELECT id FROM territory_ancestry ORDER BY depth ASC";

pub(super) fn row_to_pg_territory(r: &Row) -> StoreResult<TerritoryOut> {
    Ok(TerritoryOut {
        id: r.get(0),
        parent_id: r.get(1),
        level: r.get(2),
        name: r.get(3),
        ibge_code: r.get(4),
        geometry_ref: r.get(5),
        centroid_lat: r.get(6),
        centroid_lon: r.get(7),
        metadata: parse_json_obj(r.get(8)),
    })
}

pub(super) fn row_to_pg_facility(r: &Row) -> StoreResult<PublicFacilityOut> {
    Ok(PublicFacilityOut {
        id: r.get(0),
        territory_id: r.get(1),
        facility_type: r.get(2),
        managing_sphere: r.get(3),
        policy_domain_code: r.get(4),
        managing_authority_id: r.get(5),
        name: r.get(6),
        address: r.get(7),
        lat: r.get(8),
        lon: r.get(9),
        source_name: r.get(10),
        metadata: parse_json_obj(r.get(11)),
    })
}

pub(super) fn row_to_pg_authority(r: &Row) -> StoreResult<AuthorityUnitOut> {
    let can_disp: i32 = r.get(6);
    let sla_days: i32 = r.get(8);
    let active: i32 = r.get(10);
    Ok(AuthorityUnitOut {
        id: r.get(0),
        parent_unit_id: r.get(1),
        name: r.get(2),
        branch: r.get(3),
        unit_kind: r.get(4),
        scope_level: r.get(5),
        can_receive_direct_dispatch: can_disp != 0,
        escalation_target_id: r.get(7),
        sla_days: i64::from(sla_days),
        official_channels: parse_json_obj(r.get(9)),
        active: active != 0,
    })
}

pub(super) fn row_to_pg_org(r: &Row) -> StoreResult<CommunityOrgOut> {
    Ok(CommunityOrgOut {
        id: r.get(0),
        name: r.get(1),
        territory_id: r.get(2),
        org_type: r.get(3),
        verification_status: r.get(4),
        public_key_pem: r.get(7),
        contact_public: parse_json_obj(r.get(5)),
        created_at: r.get(6),
    })
}

pub(crate) async fn pg_get_territory_ancestry<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = client
        .query(PG_TERRITORY_ANCESTRY_SQL, &[&territory_id])
        .await
        .map_err(|e| pg_err("get_territory_ancestry", e))?;
    if rows.is_empty() {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    }
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

pub(crate) async fn pg_get_territory_descendants<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = client
        .query(PG_TERRITORY_SUBTREE_SQL, &[&territory_id])
        .await
        .map_err(|e| pg_err("get_territory_descendants", e))?;
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

pub(crate) async fn pg_ensure_verified_active_osc<C: GenericClient + Sync>(
    client: &C,
    org_id: &str,
) -> StoreResult<()> {
    if is_synthetic_community_org(org_id) {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Organização comunitária '{org_id}' pertence à reserva sintética bloqueada para governança."
            ),
        });
    }
    let row = client
        .query_opt(
            "SELECT verification_status FROM community_orgs WHERE id = $1",
            &[&org_id],
        )
        .await
        .map_err(|e| pg_err("ensure_verified_active_osc", e))?;
    let Some(r) = row else {
        return Err(StoreError::NotFound(format!(
            "Organização comunitária não encontrada: {org_id}"
        )));
    };
    let status: String = r.get(0);
    if status != "verified" {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Organização comunitária '{org_id}' está com status '{status}' (exigido: 'verified')."
            ),
        });
    }
    let exile_row = client
        .query_opt(
            "SELECT phase FROM community_org_rehab_states WHERE org_id = $1",
            &[&org_id],
        )
        .await
        .map_err(|e| pg_err("ensure_verified_active_osc_exile", e))?;
    if let Some(er) = exile_row {
        let phase: String = er.get(0);
        if phase != "active" {
            return Err(StoreError::Auth {
                status: 403,
                message: format!(
                    "Organização comunitária '{org_id}' encontra-se em quarentena/reabilitação (fase '{phase}') por desvio prévio."
                ),
            });
        }
    }
    Ok(())
}

pub(crate) async fn pg_resolve_mandate_signals_and_attribution<C: GenericClient + Sync>(
    client: &C,
    mandate_id: &str,
    now_str: &str,
) -> StoreResult<Option<MandateAttributionBreakdown>> {
    let meta_row = client
        .query_opt(
            "SELECT authority_unit_id, term_start, term_end, status FROM mandates WHERE id = $1",
            &[&mandate_id],
        )
        .await
        .map_err(|e| pg_err("signal_ids_mandate_auth", e))?;
    let Some(mr) = meta_row else {
        return Ok(None);
    };
    let auth_id: String = mr.get(0);
    let term_start: String = mr.get(1);
    let term_end: Option<String> = mr.get(2);
    let status: String = mr.get(3);

    let rows = client
        .query(
            "SELECT s.id, s.created_at, s.updated_at, s.trust_tier
             FROM algedonic_signals s
             WHERE s.id IN (
                 SELECT sat.signal_id FROM signal_authority_targets sat WHERE sat.mandate_id = $1
                 UNION
                 SELECT s2.id FROM algedonic_signals s2 WHERE s2.primary_authority_unit_id = $2
                 UNION
                 SELECT sat2.signal_id FROM signal_authority_targets sat2
                  WHERE sat2.authority_unit_id = $2 AND sat2.status <> 'reference_only'
             )
               AND s.trust_tier <> 'flagged_anomaly'
             ORDER BY s.created_at ASC, s.id ASC",
            &[&mandate_id, &auth_id],
        )
        .await
        .map_err(|e| pg_err("signal_ids_mandate", e))?;
    let candidates: Vec<(String, String, String, String)> = rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();
    Ok(Some(classify_mandate_signals(
        &auth_id,
        &term_start,
        term_end.as_deref(),
        &status,
        now_str,
        &candidates,
    )))
}

pub(crate) async fn pg_signal_ids_for_entity<C: GenericClient + Sync>(
    client: &C,
    entity_type: &str,
    entity_id: &str,
) -> StoreResult<Vec<String>> {
    let rows = match entity_type {
        "facility" => client
            .query(
                "SELECT id FROM algedonic_signals WHERE facility_id = $1",
                &[&entity_id],
            )
            .await
            .map_err(|e| pg_err("signal_ids_facility", e))?,
        "authority" => client
            .query(
                "SELECT id FROM algedonic_signals WHERE primary_authority_unit_id = $1
                 UNION
                 SELECT signal_id FROM signal_authority_targets
                  WHERE authority_unit_id = $1 AND status <> 'reference_only'",
                &[&entity_id],
            )
            .await
            .map_err(|e| pg_err("signal_ids_authority", e))?,
        "territory" => {
            let sql = format!(
                "SELECT id FROM algedonic_signals WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})"
            );
            client
                .query(&sql, &[&entity_id])
                .await
                .map_err(|e| pg_err("signal_ids_territory", e))?
        }
        "mandate" => {
            let now_str = utc_now_iso();
            let ids = pg_resolve_mandate_signals_and_attribution(client, entity_id, &now_str)
                .await?
                .map(|b| b.signal_ids)
                .unwrap_or_default();
            return Ok(ids);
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
            .map_err(|e| pg_err("signal_ids_contractor", e))?,
        _ => {
            return Err(StoreError::BadRequest(format!(
                "entity_type inválido: {entity_type}"
            )));
        }
    };
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

pub(crate) async fn pg_compute_metrics_for_signals<C: GenericClient + Sync>(
    client: &C,
    signal_ids: &[String],
    now_str: &str,
    min_quorum: i64,
    include_temporal_delta: bool,
    authority_filter: Option<&str>,
) -> StoreResult<ReputationMetrics> {
    pg_compute_metrics_for_signals_windowed(
        client,
        signal_ids,
        now_str,
        min_quorum,
        include_temporal_delta,
        authority_filter,
        None,
    )
    .await
}

pub(crate) async fn pg_compute_metrics_for_signals_windowed<C: GenericClient + Sync>(
    client: &C,
    signal_ids: &[String],
    now_str: &str,
    min_quorum: i64,
    include_temporal_delta: bool,
    authority_filter: Option<&str>,
    window: Option<MetricTimeWindow<'_>>,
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

    let raw_rows = client
        .query(
            "SELECT id, trust_tier, current_escalation_stage::BIGINT, sla_due_at, updated_at, created_at
             FROM algedonic_signals
             WHERE id = ANY($1)",
            &[&signal_ids],
        )
        .await
        .map_err(|e| pg_err("compute_metrics_signals", e))?;
    let rows: Vec<(String, String, i64, Option<String>, String, String)> = raw_rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5)))
        .collect();

    let (_, eligible_ids) = aggregate_reputation_inputs_with_created(
        &rows,
        &[],
        now_str,
        window,
        min_quorum,
        TemporalDeltas::default(),
    );

    let mut event_rows: Vec<(String, String, String, String)> = Vec::new();
    if !eligible_ids.is_empty() {
        let raw_ev_rows = if let Some(auth_id) = authority_filter.filter(|s| !s.trim().is_empty()) {
            client
                .query(
                    "SELECT signal_id, event_kind, COALESCE(response_kind, ''), created_at
                     FROM authority_events
                     WHERE signal_id = ANY($1) AND authority_unit_id = $2",
                    &[&eligible_ids, &auth_id],
                )
                .await
                .map_err(|e| pg_err("compute_metrics_events_auth", e))?
        } else {
            client
                .query(
                    "SELECT signal_id, event_kind, COALESCE(response_kind, ''), created_at
                     FROM authority_events
                     WHERE signal_id = ANY($1)",
                    &[&eligible_ids],
                )
                .await
                .map_err(|e| pg_err("compute_metrics_events", e))?
        };
        event_rows = raw_ev_rows
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
    }

    let deltas = if include_temporal_delta {
        compute_temporal_deltas_from_rows(&rows, &event_rows, now_str, window)
    } else {
        TemporalDeltas::default()
    };

    let (rep_input, _) = aggregate_reputation_inputs_with_created(
        &rows,
        &event_rows,
        now_str,
        window,
        min_quorum,
        deltas,
    );
    Ok(compute_anti_shadow_reputation(rep_input))
}

pub(crate) async fn pg_evaluate_structural_load<C: GenericClient + Sync>(
    client: &C,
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
        if mun_tid.is_none()
            && let Some(r) = client
                .query_opt("SELECT level FROM territories WHERE id = $1", &[&anc])
                .await
                .map_err(|e| pg_err("structural_load_level", e))?
        {
            let lvl: String = r.get(0);
            if lvl == "municipality" {
                mun_tid = Some(anc.clone());
            }
        }
        let rows = client
            .query(
                "SELECT metric_key, metric_value_x10000
                 FROM territory_indicators
                 WHERE territory_id = $1
                   AND metric_key IN (
                       'habitantes_por_ct',
                       'indice_cobertura_rede_protecao',
                       'populacao_0_17',
                       'populacao_total'
                   )
                 ORDER BY reference_year DESC",
                &[&anc],
            )
            .await
            .map_err(|e| pg_err("structural_load_ind", e))?;
        for r in rows {
            let k: String = r.get(0);
            let v_x10000: i64 = r.get(1);
            metrics_x10000.entry(k.clone()).or_insert(v_x10000);
            metrics.entry(k).or_insert((v_x10000 as f64) / 10_000.0);
        }
        if (metrics_x10000.contains_key("habitantes_por_ct")
            || metrics_x10000.contains_key("indice_cobertura_rede_protecao"))
            && mun_tid.is_some()
        {
            break;
        }
    }

    let ref_tid = mun_tid.as_deref().unwrap_or(tid);
    let fy_row = client
        .query_opt(
            "SELECT fiscal_year::BIGINT
             FROM budget_execution_loa
             WHERE territory_id = $1
             GROUP BY fiscal_year
             ORDER BY
                CASE WHEN MAX(COALESCE(is_provisional, 0)) = 0
                      AND (COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0)
                     THEN 0 ELSE 1 END ASC,
                CASE WHEN COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0
                     THEN 0 ELSE 1 END ASC,
                fiscal_year DESC
             LIMIT 1",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("structural_load_max_fy", e))?;
    let latest_fy: Option<i64> = fy_row.map(|r| r.get(0));
    let loa_totals = if let Some(fy) = latest_fy {
        let fy_i32 = i32::try_from(fy).unwrap_or(i32::MAX);
        let lr = client
            .query(
                "SELECT COALESCE(authorized_cents, 0)::BIGINT, COALESCE(paid_cents, 0)::BIGINT,
                        COALESCE(liquidated_cents, 0)::BIGINT, COALESCE(budget_basis, 'dca_committed'),
                        COALESCE(is_provisional, 0)::BIGINT
                 FROM budget_execution_loa WHERE territory_id = $1 AND fiscal_year = $2",
                &[&ref_tid, &fy_i32],
            )
            .await
            .map_err(|e| pg_err("structural_load_loa", e))?;
        let mut tot_auth = 0_i64;
        let mut tot_paid = 0_i64;
        let mut any_prov = false;
        let mut any_loa = false;
        for row in lr {
            let auth_c: i64 = row.get(0);
            let paid_c: i64 = row.get(1);
            let liq_c: i64 = row.get(2);
            let basis: String = row.get(3);
            let is_prov = row.get::<_, i64>(4) != 0;
            let (eff_p, eff_b) = effective_loa_row_execution(&basis, paid_c, liq_c);
            tot_auth = tot_auth.saturating_add(auth_c.max(0));
            tot_paid = tot_paid.saturating_add(eff_p.max(0));
            any_prov |= is_prov;
            any_loa |= eff_b != "dca_committed";
        }
        if any_prov || tot_auth <= 0 || (any_loa && tot_paid <= 0) {
            None
        } else {
            Some((tot_auth, tot_paid))
        }
    } else {
        None
    };

    let fac_sql = format!(
        "SELECT COUNT(*)::BIGINT FROM public_facilities
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
           AND (facility_type NOT IN ('school', 'daycare')
                OR COALESCE(CASE WHEN metadata_json LIKE '{{%' THEN (metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))"
    );
    let raw_facilities_count: i64 = client
        .query_one(&fac_sql, &[&ref_tid])
        .await
        .map_err(|e| pg_err("structural_load_fac", e))?
        .get(0);
    let axis_b_ingested: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM territory_data_provenance
             WHERE territory_id = $1 AND axis_code = 'B' AND status IN ('ingested', 'measured_zero')",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("structural_load_prov", e))?
        .get(0);
    let axis_b_truncated: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM territory_data_provenance
             WHERE territory_id = $1 AND axis_code = 'B' AND COALESCE(is_truncated, 0) = 1",
            &[&ref_tid],
        )
        .await
        .map_err(|e| pg_err("structural_load_trunc", e))?
        .get(0);
    let facilities_count_opt = (axis_b_truncated == 0
        && (raw_facilities_count > 0 || axis_b_ingested > 0))
        .then_some(raw_facilities_count);

    let loa_floor_ipca_factor_ppm = if let Some(fy) = latest_fy {
        let base_ipca: Option<i64> = client
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'ipca_indice_numero' AND reference_year = 2020
                 ORDER BY is_provisional ASC, updated_at DESC, id DESC LIMIT 1",
                &[],
            )
            .await
            .ok()
            .flatten()
            .map(|r| r.get(0));
        let fy_i32 = i32::try_from(fy).unwrap_or(i32::MAX);
        let fy_ipca: Option<i64> = client
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'ipca_indice_numero' AND reference_year = $1
                 ORDER BY is_provisional ASC, updated_at DESC, id DESC LIMIT 1",
                &[&fy_i32],
            )
            .await
            .ok()
            .flatten()
            .map(|r| r.get(0));
        compute_ipca_factor_ppm(base_ipca, fy_ipca)
    } else {
        None
    };

    Ok(assemble_structural_load(
        &metrics_x10000,
        metrics,
        facilities_count_opt,
        loa_totals,
        loa_floor_ipca_factor_ppm,
    ))
}

pub(crate) async fn pg_load_all_uf_mortality_peers<C: GenericClient + Sync>(
    client: &C,
) -> StoreResult<UfMortalityPeersMap> {
    let rows = client
        .query(
            "SELECT t.parent_id, t.id, ranked.metric_key, ranked.metric_value_x10000
             FROM (
                 SELECT territory_id, metric_key, metric_value_x10000,
                        ROW_NUMBER() OVER (
                            PARTITION BY territory_id, metric_key
                            ORDER BY reference_year DESC, id DESC
                        ) AS rn
                 FROM territory_indicators
                 WHERE metric_key IN ('populacao_total', 'taxa_mortalidade_infantil')
             ) ranked
             JOIN territories t ON t.id = ranked.territory_id
             WHERE t.level = 'municipality'
               AND t.parent_id IS NOT NULL
               AND ranked.rn = 1",
            &[],
        )
        .await
        .map_err(|e| pg_err("load_all_uf_mortality_peers", e))?;
    let mut by_mun: HashMap<(String, String), (Option<i64>, Option<i64>)> = HashMap::new();
    for r in rows {
        let parent_id: String = r.get(0);
        let tid: String = r.get(1);
        let mkey: String = r.get(2);
        let val: i64 = r.get(3);
        let entry = by_mun.entry((parent_id, tid)).or_insert((None, None));
        if mkey == "populacao_total" {
            entry.0 = Some((val + 5_000) / 10_000);
        } else if mkey == "taxa_mortalidade_infantil" {
            entry.1 = Some(val);
        }
    }
    let mut out: UfMortalityPeersMap = HashMap::new();
    for ((parent_id, tid), (pop_opt, mort_opt)) in by_mun {
        if let Some(mort) = mort_opt {
            out.entry(parent_id)
                .or_default()
                .push((tid, pop_opt, mort));
        }
    }
    Ok(out)
}

pub(crate) async fn pg_compute_official_outcome_bundle<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<OfficialOutcomeBundle> {
    pg_compute_official_outcome_bundle_with_peers(client, territory_id, None).await
}

pub(crate) async fn pg_compute_official_outcome_bundle_with_peers<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<OfficialOutcomeBundle> {
    let ancestry = pg_get_territory_ancestry(client, territory_id)
        .await
        .unwrap_or_else(|_| vec![String::from(territory_id)]);

    let mut indicator_chain: Vec<String> = Vec::new();
    let mut municipality_tid: Option<String> = None;
    for anc in &ancestry {
        let lvl: Option<String> = client
            .query_opt("SELECT level FROM territories WHERE id = $1", &[&anc])
            .await
            .map_err(|e| pg_err("outcome_chain_lvl", e))?
            .map(|r| r.get(0));
        indicator_chain.push(anc.clone());
        if lvl.as_deref() == Some("municipality") {
            municipality_tid = Some(anc.clone());
            break;
        }
    }
    if indicator_chain.is_empty() {
        indicator_chain.push(String::from(territory_id));
    }
    let prov_and_loa_tid = municipality_tid.unwrap_or_else(|| String::from(territory_id));

    let mut raw_indicators: BTreeMap<String, RawIndicatorValue> = BTreeMap::new();
    let keys_owned: Vec<String> = OFFICIAL_INDICATOR_KEYS
        .iter()
        .map(|&s| String::from(s))
        .collect();
    for tid in &indicator_chain {
        let rows = client
            .query(
                "SELECT metric_key, metric_value_x10000, reference_year::BIGINT,
                        COALESCE(is_provisional, 0)::BIGINT, reference_period
                 FROM territory_indicators
                 WHERE territory_id = $1
                   AND metric_key = ANY($2)
                 ORDER BY reference_year DESC, updated_at DESC, id DESC",
                &[&tid, &keys_owned],
            )
            .await
            .map_err(|e| pg_err("outcome_indicators", e))?;
        for r in rows {
            raw_indicators.entry(r.get(0)).or_insert(RawIndicatorValue {
                value_x10000: r.get(1),
                reference_year: r.get(2),
                is_provisional: r.get::<_, i64>(3) != 0,
                reference_period: r.get(4),
            });
        }
    }

    let latest_fy: Option<i64> = client
        .query_opt(
            "SELECT fiscal_year::BIGINT
             FROM budget_execution_loa
             WHERE territory_id = $1
             GROUP BY fiscal_year
             ORDER BY
                CASE WHEN MAX(COALESCE(is_provisional, 0)) = 0
                      AND (COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0)
                     THEN 0 ELSE 1 END ASC,
                CASE WHEN COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0
                     THEN 0 ELSE 1 END ASC,
                fiscal_year DESC
             LIMIT 1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_loa_fy", e))?
        .map(|r| r.get(0));
    let loa = if let Some(fy) = latest_fy {
        let fy_i32 = i32::try_from(fy).unwrap_or(i32::MAX);
        let lr = client
            .query(
                "SELECT loa_function_code,
                        COALESCE(authorized_cents, 0)::BIGINT,
                        COALESCE(paid_cents, 0)::BIGINT,
                        COALESCE(liquidated_cents, 0)::BIGINT,
                        COALESCE(budget_basis, 'dca_committed'),
                        COALESCE(is_provisional, 0)::BIGINT
                 FROM budget_execution_loa
                 WHERE territory_id = $1 AND fiscal_year = $2
                 ORDER BY authorized_cents DESC, loa_function_code ASC",
                &[&prov_and_loa_tid, &fy_i32],
            )
            .await
            .map_err(|e| pg_err("outcome_loa_sum", e))?;
        let rows: Vec<(String, i64, i64, i64, String, bool)> = lr
            .into_iter()
            .map(|row| {
                (
                    row.get(0),
                    row.get(1),
                    row.get(2),
                    row.get(3),
                    row.get(4),
                    row.get::<_, i64>(5) != 0,
                )
            })
            .collect();
        summarize_loa_execution_rows(fy, rows)
    } else {
        LatestLoaSummary::default()
    };

    let amend_row = client
        .query_opt(
            "SELECT fiscal_year::BIGINT, COALESCE(SUM(allocated_cents), 0)::BIGINT
             FROM parliamentary_amendments
             WHERE territory_id = $1
             GROUP BY fiscal_year
             ORDER BY fiscal_year DESC
             LIMIT 1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_amendments", e))?;
    let (amendments_latest_fy, amendments_allocated_cents) = match amend_row {
        Some(r) => (Some(r.get(0)), Some(r.get(1))),
        None => (None, None),
    };

    let mut prov = ProvenanceCounts::default();
    let p_rows = client
        .query(
            "SELECT status, COUNT(*)::BIGINT
             FROM territory_data_provenance
             WHERE territory_id = $1
             GROUP BY status",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_prov_counts", e))?;
    for r in p_rows {
        let status: String = r.get(0);
        let cnt: i64 = r.get(1);
        let c = u32::try_from(cnt.max(0)).unwrap_or(u32::MAX);
        match status.as_str() {
            "ingested" => prov.ingested_sources = c,
            "measured_zero" => prov.measured_zero_sources = c,
            "inapplicable" => prov.inapplicable_sources = c,
            "entity_omission_verified" => prov.entity_omissions_verified = c,
            "connector_pending" => prov.pending_connectors = c,
            "source_unavailable" => prov.unavailable_sources = c,
            _ => {}
        }
    }

    let mut prov_by_source: BTreeMap<String, SourceProvenanceInfo> = BTreeMap::new();
    let s_rows = client
        .query(
            "SELECT source_code, status, COALESCE(is_truncated, 0)::BIGINT, COALESCE(is_provisional, 0)::BIGINT
             FROM territory_data_provenance
             WHERE territory_id = $1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_prov_source", e))?;
    for r in s_rows {
        prov_by_source.insert(
            r.get(0),
            SourceProvenanceInfo {
                status: r.get(1),
                is_truncated: r.get::<_, i64>(2) != 0,
                is_provisional: r.get::<_, i64>(3) != 0,
            },
        );
    }

    let fac_row = client
        .query_one(
            "WITH RECURSIVE territory_subtree(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
             )
             SELECT
                COALESCE(SUM(CASE WHEN facility_type IN ('ubs', 'caps', 'hospital_or_upa') THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE
                    WHEN facility_type IN ('school', 'daycare')
                     AND COALESCE(
                         CASE WHEN metadata_json LIKE '{%' THEN (metadata_json::jsonb ->> 'operational_status') END,
                         'ativa'
                     ) NOT IN ('paralisada', 'extinta')
                    THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN facility_type IN ('cultural_space', 'sports_space') THEN 1 ELSE 0 END), 0)::BIGINT
             FROM public_facilities
             WHERE territory_id IN (SELECT id FROM territory_subtree)",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("outcome_facilities", e))?;
    let cnes_count: i64 = fac_row.get(0);
    let school_count: i64 = fac_row.get(1);
    let cultural_count: i64 = fac_row.get(2);

    let bs_row = client
        .query_one(
            "WITH RECURSIVE territory_subtree(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
             )
             SELECT
                (SELECT COUNT(*)::BIGINT FROM algedonic_signals WHERE territory_id IN (SELECT id FROM territory_subtree)),
                (SELECT COUNT(*)::BIGINT FROM public_facilities WHERE territory_id IN (SELECT id FROM territory_subtree))",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_blind_spot_cnt", e))?;
    let signals_count: i64 = bs_row.get(0);
    let facilities_count: i64 = bs_row.get(1);

    let pop_total_x10000 = raw_indicators.get("populacao_total").map(|r| r.value_x10000);
    let axis_b_ingested: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM territory_data_provenance
             WHERE territory_id = $1 AND axis_code = 'B' AND status IN ('ingested', 'measured_zero')",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_blind_spot_axis_b", e))?
        .get(0);
    let axis_b_truncated: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM territory_data_provenance
             WHERE territory_id = $1 AND axis_code = 'B' AND COALESCE(is_truncated, 0) = 1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_blind_spot_axis_b_trunc", e))?
        .get(0);

    let mort_keys = vec![
        String::from("taxa_mortalidade_infantil"),
        String::from("sinasc_nascidos_vivos"),
        String::from("nascidos_vivos"),
        String::from("registro_civil_nascidos_vivos"),
    ];
    let mort_rows: Vec<(String, i64, i64)> = client
        .query(
            "SELECT metric_key, metric_value_x10000, reference_year::BIGINT
             FROM territory_indicators
             WHERE territory_id = $1 AND metric_key = ANY($2)
             ORDER BY reference_year DESC, updated_at DESC, id DESC",
            &[&prov_and_loa_tid, &mort_keys],
        )
        .await
        .map_err(|e| pg_err("outcome_mort_series", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    let mortality_multiyear_series = extract_mortality_multiyear_series(&mort_rows);

    let uf_parent_opt: Option<String> = client
        .query_opt(
            "SELECT parent_id FROM territories WHERE id = $1",
            &[&prov_and_loa_tid],
        )
        .await
        .map_err(|e| pg_err("outcome_uf_parent", e))?
        .and_then(|r| r.get(0));
    let target_pop = pop_total_x10000.map(|v| (v + 5_000) / 10_000).filter(|&p| p > 0);
    let peer_prior_infant_mortality_x100 = if let Some(ref uf_tid) = uf_parent_opt
        && mortality_multiyear_series.len() >= 3
    {
        if let Some(pm) = peer_map {
            let peer_rows: Vec<(Option<i64>, i64)> = pm
                .get(uf_tid)
                .map(|v| {
                    v.iter()
                        .filter(|(tid, _, _)| tid != &prov_and_loa_tid)
                        .map(|&(_, pop, mort)| (pop, mort))
                        .collect()
                })
                .unwrap_or_default();
            select_peer_mortality_prior_x100(target_pop, &peer_rows)
        } else {
            let peer_rows: Vec<(Option<i64>, i64)> = client
                .query(
                    "SELECT
                        (SELECT ti_pop.metric_value_x10000 FROM territory_indicators ti_pop
                         WHERE ti_pop.territory_id = t.id AND ti_pop.metric_key = 'populacao_total'
                         ORDER BY ti_pop.reference_year DESC, ti_pop.id DESC LIMIT 1) AS pop_x10000,
                        (SELECT ti_m.metric_value_x10000 FROM territory_indicators ti_m
                         WHERE ti_m.territory_id = t.id AND ti_m.metric_key = 'taxa_mortalidade_infantil'
                         ORDER BY ti_m.reference_year DESC, ti_m.id DESC LIMIT 1) AS mort_x10000
                     FROM territories t
                     WHERE t.parent_id = $1 AND t.level = 'municipality' AND t.id != $2",
                    &[uf_tid, &prov_and_loa_tid],
                )
                .await
                .map_err(|e| pg_err("outcome_peer_mort", e))?
                .into_iter()
                .filter_map(|r| {
                    let p_opt: Option<i64> = r.get(0);
                    let m_opt: Option<i64> = r.get(1);
                    m_opt.map(|m| (p_opt.map(|p| (p + 5_000) / 10_000), m))
                })
                .collect();
            select_peer_mortality_prior_x100(target_pop, &peer_rows)
        }
    } else {
        None
    };

    let cir_ctx = pg_load_sus_cir_hospital_context(client, &prov_and_loa_tid, target_pop).await?;

    Ok(assemble_official_outcome_bundle_with_cir(
        OfficialBundleInputs {
            raw_indicators,
            loa,
            amendments_latest_fy,
            amendments_allocated_cents,
            prov,
            prov_by_source,
            cnes_count,
            school_count,
            cultural_count,
            blind_spot_signals_count: signals_count,
            blind_spot_facilities_count: facilities_count,
            blind_spot_pop_total_x10000: pop_total_x10000,
            blind_spot_axis_b_ingested: axis_b_ingested,
            blind_spot_axis_b_truncated: axis_b_truncated,
            mortality_multiyear_series,
            peer_prior_infant_mortality_x100,
        },
        &cir_ctx,
    ))
}

async fn pg_load_sus_cir_hospital_context<C: GenericClient + Sync>(
    client: &C,
    municipality_tid: &str,
    pop_total: Option<i64>,
) -> StoreResult<SusCirHospitalContext> {
    let tables_count: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM information_schema.tables
             WHERE table_schema = current_schema()
               AND table_name IN ('territory_meshes', 'territory_memberships')",
            &[],
        )
        .await
        .map_err(|e| pg_err("sus_cir_tables_check", e))?
        .get(0);
    if tables_count < 2 {
        return Ok(SusCirHospitalContext {
            population_total: pop_total,
            sus_cir_pactuated: false,
            cir_sus_beds_per_1k_x100: None,
        });
    }

    let groups: Vec<(String, String)> = client
        .query(
            "SELECT DISTINCT m.mesh_id, m.parent_territory_id
             FROM territory_memberships m
             JOIN territory_meshes tm ON tm.mesh_id = m.mesh_id
             WHERE m.child_territory_id = $1
               AND (tm.mesh_id = 'sus_cir' OR tm.mesh_kind = 'sus_cir')
               AND (m.valid_to IS NULL OR m.valid_to = '')
             ORDER BY m.mesh_id ASC, m.parent_territory_id ASC",
            &[&municipality_tid],
        )
        .await
        .map_err(|e| pg_err("sus_cir_groups", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    if groups.is_empty() {
        return Ok(SusCirHospitalContext {
            population_total: pop_total,
            sus_cir_pactuated: false,
            cir_sus_beds_per_1k_x100: None,
        });
    }

    let has_codd_tag: bool = client
        .query_one(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'territory_indicators'
                  AND column_name = 'codd_tag'
             )",
            &[],
        )
        .await
        .map_err(|e| pg_err("sus_cir_codd_col", e))?
        .get(0);
    let metric_sql = if has_codd_tag {
        "SELECT metric_value_x10000
         FROM territory_indicators
         WHERE territory_id = $1 AND metric_key = $2 AND COALESCE(codd_tag, 0) = 0
         ORDER BY reference_year DESC, updated_at DESC, id DESC
         LIMIT 1"
    } else {
        "SELECT metric_value_x10000
         FROM territory_indicators
         WHERE territory_id = $1 AND metric_key = $2
         ORDER BY reference_year DESC, updated_at DESC, id DESC
         LIMIT 1"
    };

    let mut best_cir_beds_per_1k_x100: Option<i64> = None;
    for (mesh_id, parent_tid) in &groups {
        let member_ids: Vec<String> = client
            .query(
                "SELECT DISTINCT child_territory_id
                 FROM territory_memberships
                 WHERE mesh_id = $1 AND parent_territory_id = $2
                   AND (valid_to IS NULL OR valid_to = '')",
                &[mesh_id, parent_tid],
            )
            .await
            .map_err(|e| pg_err("sus_cir_members", e))?
            .into_iter()
            .map(|r| r.get(0))
            .collect();

        let mut total_cir_pop: i128 = 0;
        let mut total_cir_beds: i128 = 0;
        let mut other_members_with_beds: usize = 0;

        for mid in &member_ids {
            let m_pop = client
                .query_opt(metric_sql, &[mid, &"populacao_total"])
                .await
                .map_err(|e| pg_err("sus_cir_m_pop", e))?
                .map(|r| (r.get::<_, i64>(0) + 5_000) / 10_000)
                .filter(|&p| p >= 100);
            if let Some(p) = m_pop {
                total_cir_pop += i128::from(p);
            }

            let cnes_beds = client
                .query_opt(metric_sql, &[mid, &"cnes_leitos_sus"])
                .await
                .map_err(|e| pg_err("sus_cir_m_beds1", e))?
                .map(|r| r.get::<_, i64>(0));
            let legacy_beds = if cnes_beds.is_none() {
                client
                    .query_opt(metric_sql, &[mid, &"leitos_sus"])
                    .await
                    .map_err(|e| pg_err("sus_cir_m_beds2", e))?
                    .map(|r| r.get::<_, i64>(0))
            } else {
                None
            };
            let m_beds = cnes_beds
                .or(legacy_beds)
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&b| b >= 0);
            if let Some(b) = m_beds {
                total_cir_beds += i128::from(b);
                if mid != municipality_tid {
                    other_members_with_beds += 1;
                }
            }
        }

        let group_rate = if other_members_with_beds > 0 && total_cir_pop > 0 {
            i64::try_from((total_cir_beds * 100_000) / total_cir_pop).ok()
        } else {
            let p_cnes_beds = client
                .query_opt(metric_sql, &[parent_tid, &"cnes_leitos_sus"])
                .await
                .map_err(|e| pg_err("sus_cir_p_beds1", e))?
                .map(|r| r.get::<_, i64>(0));
            let p_legacy_beds = if p_cnes_beds.is_none() {
                client
                    .query_opt(metric_sql, &[parent_tid, &"leitos_sus"])
                    .await
                    .map_err(|e| pg_err("sus_cir_p_beds2", e))?
                    .map(|r| r.get::<_, i64>(0))
            } else {
                None
            };
            let parent_beds = p_cnes_beds
                .or(p_legacy_beds)
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&b| b >= 0);
            let parent_pop = client
                .query_opt(metric_sql, &[parent_tid, &"populacao_total"])
                .await
                .map_err(|e| pg_err("sus_cir_p_pop", e))?
                .map(|r| (r.get::<_, i64>(0) + 5_000) / 10_000)
                .filter(|&p| p >= 100);
            match (
                parent_beds,
                parent_pop
                    .map(i128::from)
                    .or((total_cir_pop > 0).then_some(total_cir_pop)),
            ) {
                (Some(b), Some(p)) if p > 0 => i64::try_from((i128::from(b) * 100_000) / p).ok(),
                _ => None,
            }
        };

        if let Some(r) = group_rate {
            best_cir_beds_per_1k_x100 = Some(best_cir_beds_per_1k_x100.map_or(r, |prev| prev.max(r)));
        }
    }

    Ok(SusCirHospitalContext {
        population_total: pop_total,
        sus_cir_pactuated: true,
        cir_sus_beds_per_1k_x100: best_cir_beds_per_1k_x100,
    })
}

pub(crate) async fn pg_evaluate_official_outcome_index<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    pg_evaluate_official_outcome_index_with_peers(client, territory_id, None).await
}

pub(crate) async fn pg_evaluate_official_outcome_index_with_peers<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let exists = client
        .query_opt("SELECT id FROM territories WHERE id = $1", &[&tid])
        .await
        .map_err(|e| pg_err("eval_outcome_exists", e))?;
    if exists.is_none() {
        return Ok(None);
    }
    Ok(Some(
        pg_compute_official_outcome_bundle_with_peers(client, tid, peer_map)
            .await?
            .index,
    ))
}

pub(crate) async fn pg_refresh_territory_stoch_snapshot<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<()> {
    pg_refresh_territory_stoch_snapshot_with_peers(client, territory_id, None).await
}

pub(crate) async fn pg_refresh_territory_stoch_snapshot_with_peers<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<()> {
    let row = client
        .query_opt(
            "SELECT name, level FROM territories WHERE id = $1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("refresh_snapshot_terr", e))?;
    let Some(r) = row else {
        return Ok(());
    };
    let name: String = r.get(0);
    let level: String = r.get(1);
    let uf_code = territory_id
        .strip_prefix("br-")
        .and_then(|s| s.split('-').next())
        .filter(|uf| uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);

    let now_str = utc_now_iso();
    let sids = pg_signal_ids_for_entity(client, "territory", territory_id).await?;
    let rep: ReputationMetricsOut =
        pg_compute_metrics_for_signals(client, &sids, &now_str, DEFAULT_MIN_QUORUM, false, None)
            .await?
            .into();
    let load = pg_evaluate_structural_load(client, Some(territory_id)).await?;
    let oi = pg_evaluate_official_outcome_index_with_peers(client, Some(territory_id), peer_map)
        .await?;
    let cue = compute_level1_cue_from_profile(&rep, oi.as_ref());

    let packed_i32 = i32::from(cue.pack());
    let off_score = oi.as_ref().and_then(|o| o.final_score_ppm);
    let s_epi = oi.as_ref().and_then(|o| o.s_epi_ppm);
    let s_vital = oi.as_ref().and_then(|o| o.s_vital_ppm);
    let s_gov = oi.as_ref().and_then(|o| o.s_gov_ppm);
    let crit_alert = i32::from(oi.as_ref().is_some_and(|o| o.critical_vital_alert));
    let opac_alert = i32::from(oi.as_ref().is_some_and(|o| o.opacity_alert));
    let blind_warn = i32::from(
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
                territory_name = EXCLUDED.territory_name,
                territory_level = EXCLUDED.territory_level,
                uf_code = EXCLUDED.uf_code,
                level1_packed_byte = EXCLUDED.level1_packed_byte,
                reputation_verdict = EXCLUDED.reputation_verdict,
                leontief_floor_ppm = EXCLUDED.leontief_floor_ppm,
                official_score_ppm = EXCLUDED.official_score_ppm,
                s_epi_ppm = EXCLUDED.s_epi_ppm,
                s_vital_ppm = EXCLUDED.s_vital_ppm,
                s_gov_ppm = EXCLUDED.s_gov_ppm,
                v_struct_ppm = EXCLUDED.v_struct_ppm,
                v_op_ppm = EXCLUDED.v_op_ppm,
                critical_vital_alert = EXCLUDED.critical_vital_alert,
                opacity_alert = EXCLUDED.opacity_alert,
                blind_spot_warning = EXCLUDED.blind_spot_warning,
                computed_at = EXCLUDED.computed_at",
            &[
                &territory_id,
                &name,
                &level,
                &uf_code,
                &packed_i32,
                &rep.verdict,
                &rep.leontief_floor_ppm,
                &off_score,
                &s_epi,
                &s_vital,
                &s_gov,
                &load.v_struct_ppm,
                &load.v_op_ppm,
                &crit_alert,
                &opac_alert,
                &blind_warn,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("refresh_snapshot_upsert", e))?;
    Ok(())
}

pub(crate) async fn pg_list_top_territory_mandates<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    limit: usize,
) -> StoreResult<Vec<TopMandateOut>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let ancestry = pg_get_territory_ancestry(client, territory_id).await?;
    let lim_i64 = limit as i64;
    for tid in &ancestry {
        let lvl: Option<String> = client
            .query_opt("SELECT level FROM territories WHERE id = $1", &[&tid])
            .await
            .map_err(|e| pg_err("top_mandates_lvl", e))?
            .map(|r| r.get(0));
        let max_year: Option<i64> = client
            .query_opt(
                "SELECT MAX(v.election_year)::BIGINT
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 WHERE v.territory_id = $1 AND m.status = 'active'",
                &[&tid],
            )
            .await
            .map_err(|e| pg_err("top_mandates_max_yr", e))?
            .and_then(|r| r.get(0));

        if let Some(election_year) = max_year {
            let ey_i32 = i32::try_from(election_year).unwrap_or(i32::MAX);
            let rows = client
                .query(
                    "SELECT m.id, m.authority_unit_id, m.holder_name, m.role_title, m.party_acronym,
                            v.territory_id, t.name, v.election_year::BIGINT, v.nominal_votes, v.vote_share_ppm,
                            m.term_status, m.status, v.source_name
                     FROM mandate_territory_votes v
                     JOIN mandates m ON m.id = v.mandate_id
                     JOIN territories t ON t.id = v.territory_id
                     WHERE v.territory_id = $1
                       AND v.election_year = $2
                       AND m.status = 'active'
                     ORDER BY v.nominal_votes DESC, m.id ASC
                     LIMIT $3",
                    &[&tid, &ey_i32, &lim_i64],
                )
                .await
                .map_err(|e| pg_err("top_mandates_query", e))?;
            if !rows.is_empty() {
                return Ok(rows
                    .into_iter()
                    .map(|r| {
                        let votes: i64 = r.get(8);
                        let share_ppm: i64 = r.get(9);
                        TopMandateOut {
                            mandate_id: r.get(0),
                            authority_unit_id: r.get(1),
                            holder_name: r.get(2),
                            role_title: r.get(3),
                            party_acronym: r.get(4),
                            territory_id: r.get(5),
                            territory_name: r.get(6),
                            election_year: r.get(7),
                            votes_received: votes,
                            nominal_votes: votes,
                            vote_share_ppm: share_ppm,
                            vote_share: (share_ppm as f64) / 1_000_000.0,
                            term_status: r.get(10),
                            status: r.get(11),
                            source_name: r.get(12),
                        }
                    })
                    .collect());
            }
        }
        if lvl.as_deref() == Some("municipality") {
            break;
        }
    }
    Ok(Vec::new())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn pg_upsert_data_provenance<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    source_url: Option<&str>,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<()> {
    let prev: Option<PreviousProvenanceSnapshot> = client
        .query_opt(
            "SELECT status, records_count, reference_year::BIGINT, payload_sha256
             FROM territory_data_provenance
             WHERE territory_id = $1 AND source_code = $2",
            &[&territory_id, &source_code],
        )
        .await
        .map_err(|e| pg_err("upsert_prov_prev", e))?
        .map(|r| PreviousProvenanceSnapshot {
            status: r.get(0),
            records_count: r.get(1),
            reference_year: r.get(2),
            payload_sha256: r.get(3),
        });

    let ref_yr_i32 = reference_year.and_then(|y| i32::try_from(y).ok());
    let rec_norm = records_count.max(0);
    client
        .execute(
            "INSERT INTO territory_data_provenance (
                territory_id, axis_code, source_code, source_label, status,
                reference_year, records_count, source_url, payload_sha256, detail, checked_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT(territory_id, source_code) DO UPDATE SET
                axis_code = EXCLUDED.axis_code,
                source_label = EXCLUDED.source_label,
                status = EXCLUDED.status,
                reference_year = EXCLUDED.reference_year,
                records_count = EXCLUDED.records_count,
                source_url = EXCLUDED.source_url,
                payload_sha256 = EXCLUDED.payload_sha256,
                detail = EXCLUDED.detail,
                checked_at = EXCLUDED.checked_at",
            &[
                &territory_id,
                &axis_code,
                &source_code,
                &source_label,
                &status,
                &ref_yr_i32,
                &rec_norm,
                &source_url,
                &payload_sha256,
                &detail,
                &checked_at,
            ],
        )
        .await
        .map_err(|e| pg_err("upsert_prov_insert", e))?;

    let changed = match prev.as_ref() {
        None => true,
        Some(p) => {
            p.status != status
                || p.records_count != rec_norm
                || p.reference_year != reference_year
                || p.payload_sha256.as_deref() != payload_sha256
        }
    };
    if changed {
        let year_txt = reference_year
            .map(|y| y.to_string())
            .unwrap_or_else(|| String::from("s/ano"));
        let hash_part = payload_sha256.unwrap_or("none");
        let dedup_seed = format!(
            "prov|{territory_id}|{source_code}|{status}|{year_txt}|{rec_norm}|{hash_part}"
        );
        let meta = json!({
            "axis_code": axis_code,
            "status": status,
            "reference_year": reference_year,
            "records_count": rec_norm,
        })
        .to_string();
        let prev_omitted = prev
            .as_ref()
            .is_some_and(|p| p.status == "entity_omission_verified");
        let spec = if status == "entity_omission_verified" {
            Some((
                "omission",
                "pain",
                4_i64,
                format!("Omissão oficial verificada · {source_label}"),
                format!("Eixo {axis_code} ({source_label}, ref. {year_txt}): {detail}"),
            ))
        } else if prev_omitted && status == "ingested" {
            Some((
                "data_update",
                "pleasure",
                3_i64,
                format!("Omissão regularizada · {source_label}"),
                format!(
                    "Eixo {axis_code} ({source_label}, ref. {year_txt}) passou a registrar {rec_norm} registro(s)."
                ),
            ))
        } else if status == "ingested" {
            Some((
                "data_update",
                "info",
                2_i64,
                format!("Dados oficiais atualizados · {source_label}"),
                format!(
                    "Eixo {axis_code} ({source_label}, ref. {year_txt}): {rec_norm} registro(s) auditados."
                ),
            ))
        } else if prev.as_ref().is_some_and(|p| p.status == "ingested")
            && status == "source_unavailable"
        {
            Some((
                "data_update",
                "pain",
                2_i64,
                format!("Fonte oficial indisponível · {source_label}"),
                format!("Eixo {axis_code} ({source_label}): {detail}"),
            ))
        } else {
            None
        };
        if let Some((category, polarity, severity, title, summary)) = spec {
            let _ = pg_record_algedonic_notification(
                client,
                &NewAlgedonicNotification {
                    dedup_seed: &dedup_seed,
                    territory_id: Some(territory_id),
                    category,
                    polarity,
                    severity,
                    title: &title,
                    summary: &summary,
                    source_code: Some(source_code),
                    entity_type: Some("provenance"),
                    entity_id: Some(source_code),
                    payload_sha256,
                    metadata_json: &meta,
                    created_at: checked_at,
                },
            )
            .await;
        }
    }
    Ok(())
}


async fn pg_resolve_device_location<C: GenericClient + Sync>(
    client: &C,
    coords: &RawDeviceCoords,
) -> StoreResult<DeviceLocationResolution> {
    let (mun_min_lat, mun_max_lat, mun_min_lon, mun_max_lon) =
        coarse_envelope_deg(coords, MUNICIPALITY_MAX_RADIUS_M);
    let mun_rows = client
        .query(
            "SELECT id, parent_id, name, centroid_lat, centroid_lon
             FROM territories
             WHERE level = 'municipality'
               AND centroid_lat BETWEEN $1 AND $2
               AND centroid_lon BETWEEN $3 AND $4",
            &[&mun_min_lat, &mun_max_lat, &mun_min_lon, &mun_max_lon],
        )
        .await
        .map_err(|e| pg_err("resolve_loc_mun", e))?;
    let mut best_mun: Option<(u64, NearestPlace)> = None;
    for r in mun_rows {
        let id: String = r.get(0);
        let parent_id: Option<String> = r.get(1);
        let name: String = r.get(2);
        let clat: f64 = r.get(3);
        let clon: f64 = r.get(4);
        let clat_m = f64_to_micro(clat);
        let clon_m = f64_to_micro(clon);
        if !coords.within_radius_m(clat_m, clon_m, MUNICIPALITY_MAX_RADIUS_M) {
            continue;
        }
        let dist_km = coords.coarse_distance_km(clat_m, clon_m);
        if best_mun.as_ref().is_none_or(|(d, _)| dist_km < *d) {
            best_mun = Some((
                dist_km,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: dist_km as f64,
                },
            ));
        }
    }

    let (rpa_min_lat, rpa_max_lat, rpa_min_lon, rpa_max_lon) =
        coarse_envelope_deg(coords, 20_000);
    let rpa_rows = client
        .query(
            "SELECT id, parent_id, name, centroid_lat, centroid_lon
             FROM territories
             WHERE level = 'rpa_or_district'
               AND centroid_lat BETWEEN $1 AND $2
               AND centroid_lon BETWEEN $3 AND $4",
            &[&rpa_min_lat, &rpa_max_lat, &rpa_min_lon, &rpa_max_lon],
        )
        .await
        .map_err(|e| pg_err("resolve_loc_rpa", e))?;
    let mut best_rpa: Option<(u64, NearestPlace)> = None;
    for r in rpa_rows {
        let id: String = r.get(0);
        let parent_id: Option<String> = r.get(1);
        let name: String = r.get(2);
        let clat: f64 = r.get(3);
        let clon: f64 = r.get(4);
        let clat_m = f64_to_micro(clat);
        let clon_m = f64_to_micro(clon);
        if !coords.within_radius_m(clat_m, clon_m, 20_000) {
            continue;
        }
        let dist_km = coords.coarse_distance_km(clat_m, clon_m);
        if best_rpa.as_ref().is_none_or(|(d, _)| dist_km < *d) {
            best_rpa = Some((
                dist_km,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: dist_km as f64,
                },
            ));
        }
    }

    let (nb_min_lat, nb_max_lat, nb_min_lon, nb_max_lon) = coarse_envelope_deg(coords, 15_000);
    let nb_rows = client
        .query(
            "SELECT id, parent_id, name, centroid_lat, centroid_lon
             FROM territories
             WHERE level = 'neighborhood'
               AND centroid_lat BETWEEN $1 AND $2
               AND centroid_lon BETWEEN $3 AND $4",
            &[&nb_min_lat, &nb_max_lat, &nb_min_lon, &nb_max_lon],
        )
        .await
        .map_err(|e| pg_err("resolve_loc_nb", e))?;
    let mut best_nb: Option<(u64, NearestPlace)> = None;
    for r in nb_rows {
        let id: String = r.get(0);
        let parent_id: Option<String> = r.get(1);
        let name: String = r.get(2);
        let clat: f64 = r.get(3);
        let clon: f64 = r.get(4);
        let clat_m = f64_to_micro(clat);
        let clon_m = f64_to_micro(clon);
        if !coords.within_radius_m(clat_m, clon_m, 15_000) {
            continue;
        }
        let dist_km = coords.coarse_distance_km(clat_m, clon_m);
        if best_nb.as_ref().is_none_or(|(d, _)| dist_km < *d) {
            best_nb = Some((
                dist_km,
                NearestPlace {
                    id,
                    name,
                    parent_id,
                    distance_km: dist_km as f64,
                },
            ));
        }
    }

    let ref_dist_km = [
        best_nb.as_ref().map(|(d, _)| *d),
        best_rpa.as_ref().map(|(d, _)| *d),
        best_mun.as_ref().map(|(d, _)| *d),
    ]
    .into_iter()
    .flatten()
    .min();

    let within_supported_area = ref_dist_km.is_some();
    Ok(DeviceLocationResolution {
        within_supported_area,
        within_recife: within_supported_area,
        accuracy_ok: coords.accuracy_ok(),
        nearest_municipality: best_mun.map(|(_, p)| p),
        nearest_rpa: best_rpa.map(|(_, p)| p),
        nearest_neighborhood: best_nb.map(|(_, p)| p),
        distance_km: ref_dist_km.map(|k| k as f64),
    })
}

async fn pg_verify_device_in_territory<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    coords: Option<&RawDeviceCoords>,
    facility_id: Option<&str>,
) -> StoreResult<LocationVerification> {
    let Some(coords) = coords else {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::NotProvided,
            matched: false,
            distance_km: None,
            accuracy_ok: false,
            detail: String::from("Localização do dispositivo não informada."),
        });
    };

    if !coords.accuracy_ok() {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsOutsideTarget,
            matched: false,
            distance_km: None,
            accuracy_ok: false,
            detail: format!("Precisão do GPS insuficiente (> {MAX_ACCEPTABLE_ACCURACY_M} m)."),
        });
    }

    if let Some(fid) = facility_id
        && let Some(r) = client
            .query_opt(
                "SELECT lat, lon, name FROM public_facilities WHERE id = $1",
                &[&fid],
            )
            .await
            .map_err(|e| pg_err("verify_dev_fac", e))?
    {
        let flat_opt: Option<f64> = r.get(0);
        let flon_opt: Option<f64> = r.get(1);
        let fname: String = r.get(2);
        if let (Some(flat), Some(flon)) = (flat_opt, flon_opt) {
            let flat_m = f64_to_micro(flat);
            let flon_m = f64_to_micro(flon);
            if coords.within_radius_m(flat_m, flon_m, 2_500) {
                return Ok(LocationVerification {
                    status: LocationVerificationStatus::GpsMatched,
                    matched: true,
                    distance_km: Some(coords.coarse_distance_km(flat_m, flon_m) as f64),
                    accuracy_ok: true,
                    detail: format!("Presença confirmada por GPS nas proximidades de {fname}."),
                });
            }
        }
    }

    let terr = client
        .query_opt(
            "SELECT level, name, centroid_lat, centroid_lon FROM territories WHERE id = $1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("verify_dev_terr", e))?;
    let Some(tr) = terr else {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    };
    let level: String = tr.get(0);
    let name: String = tr.get(1);
    let clat: Option<f64> = tr.get(2);
    let clon: Option<f64> = tr.get(3);

    let ancestry = pg_get_territory_ancestry(client, territory_id).await?;
    let resolution = pg_resolve_device_location(client, coords).await?;
    if resolution.within_supported_area
        && let Some(ref rpa) = resolution.nearest_rpa
        && ancestry.iter().any(|a| a == &rpa.id)
    {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsMatched,
            matched: true,
            distance_km: resolution.distance_km,
            accuracy_ok: true,
            detail: format!("Presença confirmada por GPS dentro de {}.", rpa.name),
        });
    }
    if resolution.within_supported_area
        && let Some(ref mun) = resolution.nearest_municipality
        && ancestry.iter().any(|a| a == &mun.id)
    {
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsMatched,
            matched: true,
            distance_km: Some(mun.distance_km),
            accuracy_ok: true,
            detail: format!("Presença confirmada por GPS no município de {}.", mun.name),
        });
    }

    if let (Some(lat), Some(lon)) = (clat, clon) {
        let lat_m = f64_to_micro(lat);
        let lon_m = f64_to_micro(lon);
        let max_m = level_match_radius_meters(&level);
        let km = coords.coarse_distance_km(lat_m, lon_m) as f64;
        if coords.within_radius_m(lat_m, lon_m, max_m) {
            return Ok(LocationVerification {
                status: LocationVerificationStatus::GpsMatched,
                matched: true,
                distance_km: Some(km),
                accuracy_ok: true,
                detail: format!("Presença confirmada por GPS no raio territorial de {name}."),
            });
        }
        return Ok(LocationVerification {
            status: LocationVerificationStatus::GpsOutsideTarget,
            matched: false,
            distance_km: Some(km),
            accuracy_ok: true,
            detail: format!(
                "Localização do dispositivo está a ~{km:.0} km de {name} (fora do raio esperado)."
            ),
        });
    }

    Ok(LocationVerification {
        status: LocationVerificationStatus::GpsOutsideTarget,
        matched: false,
        distance_km: resolution.distance_km,
        accuracy_ok: true,
        detail: String::from("Não foi possível confirmar presença do dispositivo neste território."),
    })
}


mod comparison;
mod dossier;
#[cfg(test)]
mod tests;

pub(crate) use dossier::pg_get_territory_dossier_with_anomalies;

impl TerritoryStorePort for PostgresCivicStore {
    fn list_policy_domains<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PolicyDomainOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query(
                    "SELECT code, popular_label, loa_function_code, loa_subfunction_codes,
                            pilot_priority, description
                     FROM policy_domains
                     ORDER BY pilot_priority DESC, code ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_policy_domains", e))?;
            Ok(rows
                .into_iter()
                .map(|r| PolicyDomainOut {
                    code: r.get(0),
                    popular_label: r.get(1),
                    loa_function_code: r.get(2),
                    loa_subfunction_codes: r.get(3),
                    pilot_priority: r.get::<_, i32>(4) != 0,
                    description: r.get(5),
                })
                .collect())
        })
    }

    fn list_territories<'a>(
        &'a self,
        level: Option<&'a str>,
        parent_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(lvl) = level.filter(|s| !s.trim().is_empty()) {
                bind.push(lvl.to_owned());
                clauses.push(format!("level = ${}", bind.len()));
            }
            if let Some(pid) = parent_id.filter(|s| !s.trim().is_empty()) {
                bind.push(pid.to_owned());
                clauses.push(format!("parent_id = ${}", bind.len()));
            }
            let mut sql = String::from(
                "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                        centroid_lat, centroid_lon, metadata_json
                 FROM territories",
            );
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY level ASC, name ASC");
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_territories", e))?;
            rows.iter().map(row_to_pg_territory).collect()
        })
    }

    fn list_territories_in_subtree<'a>(
        &'a self,
        root_territory_id: &'a str,
        level: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut sql = format!(
                "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                        centroid_lat, centroid_lon, metadata_json
                 FROM territories WHERE id IN ({PG_TERRITORY_SUBTREE_SQL})"
            );
            let rows = if let Some(lvl) = level.filter(|s| !s.trim().is_empty()) {
                sql.push_str(" AND level = $2 ORDER BY name ASC");
                client
                    .query(&sql, &[&root_territory_id, &lvl])
                    .await
                    .map_err(|e| pg_err("list_territories_in_subtree_lvl", e))?
            } else {
                sql.push_str(" ORDER BY level ASC, name ASC");
                client
                    .query(&sql, &[&root_territory_id])
                    .await
                    .map_err(|e| pg_err("list_territories_in_subtree", e))?
            };
            rows.iter().map(row_to_pg_territory).collect()
        })
    }

    fn get_territory_by_id<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<TerritoryOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let row = client
                .query_opt(
                    "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                            centroid_lat, centroid_lon, metadata_json
                     FROM territories WHERE id = $1",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("get_territory_by_id", e))?;
            row.as_ref().map(row_to_pg_territory).transpose()
        })
    }

    fn get_territory_ancestry<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_get_territory_ancestry(&client, territory_id).await
        })
    }

    fn resolve_territory_by_name<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        municipality_id: Option<&'a str>,
        city_name: Option<&'a str>,
        uf: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<String>>> {
        Box::pin(async move {
            let client = self.client().await?;
            for candidate in [territory_id, municipality_id].into_iter().flatten() {
                let trimmed = candidate.trim();
                if !trimmed.is_empty() {
                    let exists: bool = client
                        .query_one(
                            "SELECT EXISTS(SELECT 1 FROM territories WHERE id = $1)",
                            &[&trimmed],
                        )
                        .await
                        .map(|r| r.get(0))
                        .unwrap_or(false);
                    if exists {
                        return Ok(Some(trimmed.to_owned()));
                    }
                }
            }
            if let Some(city) = city_name.map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(uf_str) = uf.map(str::trim).filter(|s| !s.is_empty()) {
                    let uf_upper = uf_str.to_ascii_uppercase();
                    let slug_prefix = format!("br-{}-%", uf_str.to_ascii_lowercase());
                    let found: Option<String> = client
                        .query_opt(
                            "SELECT id FROM territories
                             WHERE level = 'municipality'
                               AND lower(name) = lower($1)
                               AND (id LIKE $2 OR upper(coalesce(NULLIF(metadata_json, '')::jsonb->>'uf', '')) = $3)
                             LIMIT 1",
                            &[&city, &slug_prefix, &uf_upper],
                        )
                        .await
                        .map_err(|e| pg_err("resolve_territory_by_name_uf", e))?
                        .map(|r| r.get(0));
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                let found: Option<String> = client
                    .query_opt(
                        "SELECT id FROM territories WHERE level = 'municipality' AND lower(name) = lower($1) LIMIT 1",
                        &[&city],
                    )
                    .await
                    .map_err(|e| pg_err("resolve_territory_by_name", e))?
                    .map(|r| r.get(0));
                if found.is_some() {
                    return Ok(found);
                }
            }
            Ok(None)
        })
    }

    fn resolve_municipality_info<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<ResolvedMunicipalityOut>>> {
        Box::pin(dossier::pg_resolve_municipality_info_port(self, territory_id))
    }

    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_get_territory_dossier_with_anomalies(&client, territory_id, false).await
        })
    }

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let trow = client
                .query_opt(
                    "SELECT name FROM territories WHERE id = $1",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("get_provenance_terr", e))?;
            let Some(tr) = trow else {
                return Err(StoreError::NotFound(format!(
                    "Território inexistente: {territory_id}"
                )));
            };
            let terr_name: String = tr.get(0);

            let rows = client
                .query(
                    "SELECT territory_id, axis_code, source_code, source_label, status,
                            reference_year::BIGINT, records_count, source_total_records,
                            COALESCE(is_truncated, 0)::BIGINT, reference_period,
                            COALESCE(is_provisional, 0)::BIGINT, budget_basis,
                            source_url, payload_sha256, detail, checked_at
                     FROM territory_data_provenance
                     WHERE territory_id = $1
                     ORDER BY axis_code ASC, source_code ASC",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("get_provenance_rows", e))?;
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
                    source_total_records: r.get(7),
                    is_truncated: r.get::<_, i64>(8) != 0,
                    reference_period: r.get(9),
                    is_provisional: r.get::<_, i64>(10) != 0,
                    budget_basis: r.get(11),
                    source_url: r.get(12),
                    payload_sha256: r.get(13),
                    detail: r.get(14),
                    checked_at: r.get(15),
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

            let mut axes_summary = Vec::with_capacity(axis_defs.len());
            for &(code, label) in axis_defs {
                let mut ingested = 0;
                let mut measured_zero = 0;
                let mut inapplicable = 0;
                let mut omissions = 0;
                let mut pending = 0;
                let mut unavailable = 0;
                for s in sources.iter().filter(|x| x.axis_code == code) {
                    match s.status.as_str() {
                        "ingested" => ingested += 1,
                        "measured_zero" => measured_zero += 1,
                        "inapplicable" => inapplicable += 1,
                        "entity_omission_verified" => omissions += 1,
                        "connector_pending" => pending += 1,
                        "source_unavailable" => unavailable += 1,
                        _ => {}
                    }
                }
                axes_summary.push(AxisProvenanceSummary {
                    axis_code: String::from(code),
                    axis_label: String::from(label),
                    ingested,
                    measured_zero,
                    inapplicable,
                    entity_omissions_verified: omissions,
                    pending_connectors: pending,
                    unavailable,
                });
            }

            let ingested_sources = sources.iter().filter(|s| s.status == "ingested").count();
            let measured_zero_sources = sources
                .iter()
                .filter(|s| s.status == "measured_zero")
                .count();
            let inapplicable_sources = sources.iter().filter(|s| s.status == "inapplicable").count();
            let entity_omissions_verified = sources
                .iter()
                .filter(|s| s.status == "entity_omission_verified")
                .count();
            let pending_connectors = sources
                .iter()
                .filter(|s| s.status == "connector_pending")
                .count();
            let unavailable_sources = sources
                .iter()
                .filter(|s| s.status == "source_unavailable")
                .count();

            Ok(TerritoryProvenanceReportOut {
                territory_id: territory_id.to_owned(),
                territory_name: terr_name,
                zero_synthetic_policy: true,
                total_sources: sources.len(),
                ingested_sources,
                measured_zero_sources,
                inapplicable_sources,
                entity_omissions_verified,
                pending_connectors,
                unavailable_sources,
                axes_summary,
                sources,
            })
        })
    }

    fn list_facilities<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        facility_type: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<PublicFacilityOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
                bind.push(tid.to_owned());
                clauses.push(format!(
                    "territory_id IN (WITH RECURSIVE territory_subtree(id, depth) AS (
                        SELECT id, 0 FROM territories WHERE id = ${}
                        UNION ALL
                        SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
                    ) SELECT id FROM territory_subtree)",
                    bind.len()
                ));
            }
            if let Some(ft) = facility_type.filter(|s| !s.trim().is_empty()) {
                bind.push(ft.to_owned());
                clauses.push(format!("facility_type = ${}", bind.len()));
            }
            if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
                bind.push(dom.to_owned());
                clauses.push(format!("policy_domain_code = ${}", bind.len()));
            }
            let mut sql = String::from(
                "SELECT id, territory_id, facility_type, managing_sphere, policy_domain_code,
                        managing_authority_id, name, address, lat, lon, source_name, metadata_json
                 FROM public_facilities",
            );
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY name ASC");
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_facilities", e))?;
            rows.iter().map(row_to_pg_facility).collect()
        })
    }

    fn list_authorities<'a>(
        &'a self,
        branch: Option<&'a str>,
        scope_level: Option<&'a str>,
        unit_kind: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<AuthorityUnitOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses = vec![String::from("u.active = 1")];
            let mut bind: Vec<String> = Vec::new();
            let mut join_terr = false;
            if let Some(b) = branch.filter(|s| !s.trim().is_empty()) {
                bind.push(b.to_owned());
                clauses.push(format!("u.branch = ${}", bind.len()));
            }
            if let Some(s) = scope_level.filter(|s| !s.trim().is_empty()) {
                bind.push(s.to_owned());
                clauses.push(format!("u.scope_level = ${}", bind.len()));
            }
            if let Some(k) = unit_kind.filter(|s| !s.trim().is_empty()) {
                bind.push(k.to_owned());
                clauses.push(format!("u.unit_kind = ${}", bind.len()));
            }
            let mut anc_vec: Option<Vec<String>> = None;
            if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
                join_terr = true;
                anc_vec = Some(pg_get_territory_ancestry(&client, tid).await?);
            }
            let mut sql = String::from(
                "SELECT DISTINCT u.id, u.parent_unit_id, u.name, u.branch, u.unit_kind,
                        u.scope_level, u.can_receive_direct_dispatch, u.escalation_target_id,
                        u.sla_days, u.official_channels_json, u.active
                 FROM authority_units u",
            );
            if join_terr {
                sql.push_str(" JOIN authority_territories at ON at.authority_unit_id = u.id");
            }
            let mut params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            if let Some(ref anc) = anc_vec {
                let idx = params.len() + 1;
                clauses.push(format!("at.territory_id = ANY(${idx})"));
                params.push(anc as &(dyn ToSql + Sync));
            }
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
            sql.push_str(" ORDER BY u.branch ASC, u.scope_level ASC, u.name ASC");
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_authorities", e))?;
            rows.iter().map(row_to_pg_authority).collect()
        })
    }

    fn get_authority_channels<'a>(
        &'a self,
        authority_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<Value>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let row = client
                .query_opt(
                    "SELECT official_channels_json FROM authority_units WHERE id = $1",
                    &[&authority_id],
                )
                .await
                .map_err(|e| pg_err("get_authority_channels", e))?;
            Ok(row.map(|r| {
                let s: String = r.get(0);
                serde_json::from_str::<Value>(&s).unwrap_or_else(|_| json!({}))
            }))
        })
    }

    fn list_community_orgs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        verified_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<CommunityOrgOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
                bind.push(tid.to_owned());
                clauses.push(format!("territory_id IN ({PG_TERRITORY_SUBTREE_SQL})"));
            }
            if verified_only {
                clauses.push(String::from("verification_status = 'verified'"));
            }
            let mut sql = String::from(
                "SELECT id, name, territory_id, org_type, verification_status, contact_public_json, created_at, public_key_pem
                 FROM community_orgs",
            );
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(
                " ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC",
            );
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_community_orgs", e))?;
            rows.iter().map(row_to_pg_org).collect()
        })
    }

    fn list_active_municipalities<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalitySummaryOut>>> {
        Box::pin(dossier::pg_list_active_municipalities_port(self))
    }

    fn compare_municipalities<'a>(
        &'a self,
        territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalityComparisonItem>>> {
        Box::pin(comparison::pg_compare_municipalities_port(self, territory_ids))
    }

    fn get_states_overview<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<Vec<StateOverviewOut>>> {
        Box::pin(comparison::pg_get_states_overview_port(self))
    }

    fn count_municipalities_catalog<'a>(&'a self) -> BoxFuture<'a, StoreResult<i64>> {
        Box::pin(async move {
            let client = self.client().await?;
            let cnt: i64 = client
                .query_one("SELECT COUNT(*)::BIGINT FROM municipalities_catalog", &[])
                .await
                .map_err(|e| pg_err("count_municipalities_catalog", e))?
                .get(0);
            Ok(cnt)
        })
    }

    fn search_municipalities_catalog<'a>(
        &'a self,
        query: Option<&'a str>,
        uf: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<CatalogMunicipalityOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();

            if let Some(u) = uf.map(str::trim).filter(|s| !s.is_empty()) {
                bind.push(u.to_uppercase());
                clauses.push(format!("c.uf = ${}", bind.len()));
            }
            let norm_q = query.map(normalize_pt_ascii).filter(|s| !s.is_empty());
            if let Some(ref q) = norm_q {
                bind.push(format!("%{q}%"));
                let p1 = bind.len();
                bind.push(q.clone());
                let p2 = bind.len();
                clauses.push(format!("(c.normalized_name LIKE ${p1} OR c.ibge_code = ${p2})"));
            }

            let sql = if clauses.is_empty() {
                String::from(
                    "WITH latest_pop AS (
                         SELECT territory_id, (metric_value_x10000 + 5000) / 10000 AS population
                         FROM (
                             SELECT territory_id, metric_value_x10000,
                                    ROW_NUMBER() OVER (PARTITION BY territory_id ORDER BY reference_year DESC, updated_at DESC) AS rn
                             FROM territory_indicators
                             WHERE metric_key = 'populacao_total'
                         ) ranked
                         WHERE rn = 1
                     ),
                     mun_t AS (
                         SELECT ibge_code, MIN(id) AS tid
                         FROM territories
                         WHERE level = 'municipality' AND ibge_code IS NOT NULL
                         GROUP BY ibge_code
                     ),
                     top_rows AS (
                         SELECT c.ibge_code, c.name, c.uf, c.state_name, c.region_name,
                                c.centroid_lat, c.centroid_lon, m.tid, lp.population
                         FROM municipalities_catalog c
                         LEFT JOIN mun_t m ON m.ibge_code = c.ibge_code
                         LEFT JOIN latest_pop lp ON lp.territory_id = m.tid
                         ORDER BY COALESCE(lp.population, -1) DESC, c.name ASC
                         LIMIT $1
                     )
                     SELECT ibge_code, name, uf, state_name, region_name,
                            centroid_lat, centroid_lon,
                            CASE
                              WHEN tid IS NOT NULL
                               AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = tid)
                              THEN tid
                            END AS active_tid,
                            population
                     FROM top_rows",
                )
            } else {
                let mut s = format!(
                    "WITH filtered AS (
                         SELECT c.ibge_code, c.name, c.uf, c.state_name, c.region_name,
                                c.centroid_lat, c.centroid_lon, c.normalized_name,
                                (SELECT t2.id FROM territories t2
                                 WHERE t2.ibge_code = c.ibge_code AND t2.level = 'municipality'
                                 LIMIT 1) AS tid
                         FROM municipalities_catalog c
                         WHERE {}
                     ),
                     base AS (
                         SELECT ibge_code, name, uf, state_name, region_name,
                                centroid_lat, centroid_lon, normalized_name, tid,
                                (SELECT (ti.metric_value_x10000 + 5000) / 10000
                                 FROM territory_indicators ti
                                 WHERE ti.territory_id = filtered.tid
                                   AND ti.metric_key = 'populacao_total'
                                 ORDER BY ti.reference_year DESC, ti.updated_at DESC
                                 LIMIT 1) AS population
                         FROM filtered
                     ),
                     top_rows AS (
                         SELECT ibge_code, name, uf, state_name, region_name,
                                centroid_lat, centroid_lon, tid, population
                         FROM base",
                    clauses.join(" AND ")
                );
                if let Some(ref q) = norm_q {
                    bind.push(q.clone());
                    let peq = bind.len();
                    bind.push(format!("{q}%"));
                    let ppre = bind.len();
                    let plim = bind.len() + 1;
                    s.push_str(&format!(
                        " ORDER BY CASE WHEN normalized_name = ${peq} THEN 0 WHEN normalized_name LIKE ${ppre} THEN 1 ELSE 2 END,
                            COALESCE(population, -1) DESC,
                            name ASC LIMIT ${plim}"
                    ));
                } else {
                    let plim = bind.len() + 1;
                    s.push_str(&format!(
                        " ORDER BY COALESCE(population, -1) DESC, name ASC LIMIT ${plim}"
                    ));
                }
                s.push_str(
                    ")
                     SELECT ibge_code, name, uf, state_name, region_name,
                            centroid_lat, centroid_lon,
                            CASE
                              WHEN tid IS NOT NULL
                               AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = tid)
                              THEN tid
                            END AS active_tid,
                            population
                     FROM top_rows",
                );
                s
            };
            let lim_i64 = limit as i64;
            let mut params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            params.push(&lim_i64);

            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("search_municipalities_catalog", e))?;
            Ok(rows
                .into_iter()
                .map(|r| CatalogMunicipalityOut {
                    ibge_code: r.get(0),
                    name: r.get(1),
                    uf: r.get(2),
                    state_name: r.get(3),
                    region_name: r.get(4),
                    centroid_lat: r.get(5),
                    centroid_lon: r.get(6),
                    active_territory_id: r.get(7),
                    population: r.get(8),
                })
                .collect())
        })
    }

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let client = self.client().await?;
            pg_refresh_territory_stoch_snapshot(&client, territory_id).await
        })
    }

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let client = self.client().await?;
            let mut sql = String::from(
                "SELECT id FROM territories WHERE level = 'municipality' ORDER BY id ASC",
            );
            if let Some(lim) = limit {
                sql.push_str(&format!(" LIMIT {}", lim.max(1)));
            }
            let rows = client
                .query(&sql, &[])
                .await
                .map_err(|e| pg_err("refresh_all_snapshots_list", e))?;
            let peer_map = pg_load_all_uf_mortality_peers(&client).await?;
            let mut updated = 0usize;
            for r in rows {
                let id: String = r.get(0);
                pg_refresh_territory_stoch_snapshot_with_peers(&client, &id, Some(&peer_map))
                    .await?;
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
        mandate_status: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>> {
        Box::pin(comparison::pg_list_reputation_rankings_port(self, entity_type, query, territory_scope_id, limit, min_quorum, mandate_status))
    }

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>> {
        Box::pin(dossier::pg_get_reputation_profile_port(self, entity_type, entity_id, min_quorum))
    }

    fn evaluate_official_outcome_index<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<OfficialOutcomeIndexOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_evaluate_official_outcome_index(&client, territory_id).await
        })
    }

    fn evaluate_structural_load<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<StructuralLoadOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_evaluate_structural_load(&client, territory_id).await
        })
    }

    fn list_top_territory_mandates<'a>(
        &'a self,
        territory_id: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<TopMandateOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_top_territory_mandates(&client, territory_id, limit).await
        })
    }

    fn resolve_device_location<'a>(
        &'a self,
        coords: RawDeviceCoords,
    ) -> BoxFuture<'a, StoreResult<DeviceLocationResolution>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_resolve_device_location(&client, &coords).await
        })
    }

    fn find_nearest_catalog_municipality<'a>(
        &'a self,
        coords: RawDeviceCoords,
        max_radius_m: u64,
    ) -> BoxFuture<'a, StoreResult<Option<CatalogCityMatch>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let (min_lat, max_lat, min_lon, max_lon) = coarse_envelope_deg(&coords, max_radius_m);
            let rows = client
                .query(
                    "SELECT ibge_code, name, uf, state_name, centroid_lat, centroid_lon
                     FROM municipalities_catalog
                     WHERE centroid_lat BETWEEN $1 AND $2
                       AND centroid_lon BETWEEN $3 AND $4",
                    &[&min_lat, &max_lat, &min_lon, &max_lon],
                )
                .await
                .map_err(|e| pg_err("nearest_catalog_mun", e))?;
            let mut best: Option<(u64, CatalogCityMatch)> = None;
            for r in rows {
                let ibge_code: String = r.get(0);
                let name: String = r.get(1);
                let uf: String = r.get(2);
                let state_name: String = r.get(3);
                let clat: f64 = r.get(4);
                let clon: f64 = r.get(5);
                let clat_m = f64_to_micro(clat);
                let clon_m = f64_to_micro(clon);
                if !coords.within_radius_m(clat_m, clon_m, max_radius_m) {
                    continue;
                }
                let dist_km = coords.coarse_distance_km(clat_m, clon_m);
                if best.as_ref().is_none_or(|(d, _)| dist_km < *d) {
                    best = Some((
                        dist_km,
                        CatalogCityMatch {
                            ibge_code,
                            name,
                            uf,
                            state_name,
                            distance_km: dist_km as f64,
                        },
                    ));
                }
            }
            Ok(best.map(|(_, m)| m))
        })
    }

    fn verify_device_in_territory<'a>(
        &'a self,
        territory_id: &'a str,
        coords: Option<RawDeviceCoords>,
        facility_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LocationVerification>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_verify_device_in_territory(&client, territory_id, coords.as_ref(), facility_id).await
        })
    }

    fn register_official_channel<'a>(
        &'a self,
        input: &'a RegisterOfficialChannelInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RegisterOfficialChannelOut>> {
        Box::pin(dossier::pg_register_official_channel_port(self, input, outbox_ctx))
    }

    fn sync_notifications_for_territory<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let client = self.client().await?;
            super::vault_notif_fed::pg_sync_notifications_from_data(&client, territory_id).await
        })
    }

    fn list_contracted_subjects_for_territory<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<ContractedSubjectsForTerritoryOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_contracted_subjects_for_territory(&client, territory_id, policy_domain_code)
                .await
        })
    }

    fn evaluate_did_3_level_for_municipality<'a>(
        &'a self,
        territory_id: &'a str,
        metric_key: &'a str,
        pre_year: i64,
        post_year: i64,
        treated_territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<DidThreeLevelResult>> {
        Box::pin(comparison::pg_evaluate_did_3_level_for_municipality_port(
            self,
            territory_id,
            metric_key,
            pre_year,
            post_year,
            treated_territory_ids,
        ))
    }
}

async fn pg_list_contracted_subjects_for_territory<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    policy_domain_code: Option<&str>,
) -> StoreResult<ContractedSubjectsForTerritoryOut> {
    let ancestry_rows = client
        .query(PG_TERRITORY_ANCESTRY_SQL, &[&territory_id])
        .await
        .map_err(|e| pg_err("contracted_subjects_ancestry", e))?;
    let ancestry: Vec<String> = ancestry_rows.into_iter().map(|r| r.get(0)).collect();
    let domain_filter = policy_domain_code.map(str::trim).filter(|s| !s.is_empty());
    let mut items: Vec<ContractedSubjectItemOut> = Vec::new();

    if !ancestry.is_empty() {
        let rank_by_tid: HashMap<&str, usize> = ancestry
            .iter()
            .enumerate()
            .map(|(idx, tid)| (tid.as_str(), idx))
            .collect();

        let contract_rows = if let Some(dom) = domain_filter {
            client
                .query(
                    "SELECT pc.id, pc.contract_number, pc.contractor_id, c.legal_name, c.cnpj,
                            c.cnpj_root_8, c.entity_kind, pc.authority_unit_id, au.name, au.unit_kind,
                            au.scope_level, pc.policy_domain_code,
                            (pc.initial_value_cents + pc.amendments_value_cents)::BIGINT AS total_value_cents,
                            COALESCE(ctt.allocation_share_ppm, 1000000)::BIGINT AS share_ppm,
                            pc.status, pc.source_name,
                            COALESCE(ctt.territory_id, pc.territory_id) AS matched_tid
                     FROM public_contracts pc
                     JOIN contractors c ON c.id = pc.contractor_id
                     JOIN authority_units au ON au.id = pc.authority_unit_id
                     LEFT JOIN contract_target_territories ctt
                       ON ctt.contract_id = pc.id
                      AND ctt.territory_id = ANY($1)
                     WHERE (pc.territory_id = ANY($1) OR ctt.territory_id IS NOT NULL)
                       AND pc.policy_domain_code = $2
                     ORDER BY CASE WHEN pc.status = 'active' THEN 0 ELSE 1 END,
                              total_value_cents DESC, pc.id ASC",
                    &[&ancestry, &dom],
                )
                .await
                .map_err(|e| pg_err("contracted_subjects_contracts_dom", e))?
        } else {
            client
                .query(
                    "SELECT pc.id, pc.contract_number, pc.contractor_id, c.legal_name, c.cnpj,
                            c.cnpj_root_8, c.entity_kind, pc.authority_unit_id, au.name, au.unit_kind,
                            au.scope_level, pc.policy_domain_code,
                            (pc.initial_value_cents + pc.amendments_value_cents)::BIGINT AS total_value_cents,
                            COALESCE(ctt.allocation_share_ppm, 1000000)::BIGINT AS share_ppm,
                            pc.status, pc.source_name,
                            COALESCE(ctt.territory_id, pc.territory_id) AS matched_tid
                     FROM public_contracts pc
                     JOIN contractors c ON c.id = pc.contractor_id
                     JOIN authority_units au ON au.id = pc.authority_unit_id
                     LEFT JOIN contract_target_territories ctt
                       ON ctt.contract_id = pc.id
                      AND ctt.territory_id = ANY($1)
                     WHERE (pc.territory_id = ANY($1) OR ctt.territory_id IS NOT NULL)
                     ORDER BY CASE WHEN pc.status = 'active' THEN 0 ELSE 1 END,
                              total_value_cents DESC, pc.id ASC",
                    &[&ancestry],
                )
                .await
                .map_err(|e| pg_err("contracted_subjects_contracts", e))?
        };

        let mut best_contracts: HashMap<String, (usize, ContractedSubjectItemOut)> = HashMap::new();
        for r in contract_rows {
            let cid: String = r.get(0);
            let cnum: String = r.get(1);
            let contractor_id: String = r.get(2);
            let contractor_name: String = r.get(3);
            let cnpj: Option<String> = r.get(4);
            let root8: Option<String> = r.get(5);
            let entity_kind: String = r.get(6);
            let au_id: String = r.get(7);
            let au_name: String = r.get(8);
            let au_kind: String = r.get(9);
            let scope_level: String = r.get(10);
            let dom: String = r.get(11);
            let total_value_cents: i64 = r.get(12);
            let share_ppm: i64 = r.get(13);
            let status: String = r.get(14);
            let source_name: String = r.get(15);
            let matched_tid: String = r.get(16);

            let rank = *rank_by_tid.get(matched_tid.as_str()).unwrap_or(&usize::MAX);
            let (group, sphere) = classify_contract_subject_group(&scope_level, &au_kind, &entity_kind);
            let computed_root8 =
                crate::algedonia_repo::extract_cnpj_root_8(cnpj.as_deref(), root8.as_deref());
            let item = ContractedSubjectItemOut {
                subject_kind: String::from("public_contract"),
                group,
                subject_id: cid.clone(),
                label: format!("{contractor_name} ({cnum})"),
                contract_id: Some(cid.clone()),
                contract_number: Some(cnum),
                concession_id: None,
                concession_code: None,
                contractor_id: Some(contractor_id),
                contractor_name,
                contractor_cnpj: cnpj,
                cnpj_root_8: computed_root8,
                authority_unit_id: au_id,
                authority_unit_name: au_name,
                authority_unit_kind: au_kind,
                regulator_authority_id: None,
                policy_domain_code: dom,
                federative_sphere: String::from(sphere),
                policy_domain_locked: true,
                federative_sphere_locked: true,
                total_value_cents,
                allocation_share_ppm: share_ppm,
                status,
                source_name,
            };
            match best_contracts.get(&cid) {
                Some((prev_rank, _)) if *prev_rank <= rank => {}
                _ => {
                    best_contracts.insert(cid, (rank, item));
                }
            }
        }
        let mut contract_list: Vec<(usize, ContractedSubjectItemOut)> =
            best_contracts.into_values().collect();
        contract_list.sort_by(|a, b| {
            a.1.status
                .cmp(&b.1.status)
                .then_with(|| b.1.total_value_cents.cmp(&a.1.total_value_cents))
                .then_with(|| a.1.subject_id.cmp(&b.1.subject_id))
        });
        items.extend(contract_list.into_iter().map(|(_, it)| it));

        let conc_rows = if let Some(dom) = domain_filter {
            client
                .query(
                    "SELECT rc.id, rc.concession_code, rc.concession_name, rc.contractor_id,
                            rc.operator_cnpj, rc.cnpj_root_8, rc.operator_name,
                            rc.granting_authority_id, ga.name, ga.unit_kind,
                            rc.regulator_authority_id, rc.policy_domain_code, rc.federative_sphere,
                            rc.status, rc.source_name, mc.territory_id
                     FROM municipality_concessions mc
                     JOIN regulated_concessions rc ON rc.id = mc.concession_id
                     JOIN authority_units ga ON ga.id = rc.granting_authority_id
                     WHERE mc.territory_id = ANY($1)
                       AND mc.policy_domain_code = $2
                     ORDER BY CASE WHEN rc.status = 'active' THEN 0 ELSE 1 END, rc.id ASC",
                    &[&ancestry, &dom],
                )
                .await
                .map_err(|e| pg_err("contracted_subjects_concs_dom", e))?
        } else {
            client
                .query(
                    "SELECT rc.id, rc.concession_code, rc.concession_name, rc.contractor_id,
                            rc.operator_cnpj, rc.cnpj_root_8, rc.operator_name,
                            rc.granting_authority_id, ga.name, ga.unit_kind,
                            rc.regulator_authority_id, rc.policy_domain_code, rc.federative_sphere,
                            rc.status, rc.source_name, mc.territory_id
                     FROM municipality_concessions mc
                     JOIN regulated_concessions rc ON rc.id = mc.concession_id
                     JOIN authority_units ga ON ga.id = rc.granting_authority_id
                     WHERE mc.territory_id = ANY($1)
                     ORDER BY CASE WHEN rc.status = 'active' THEN 0 ELSE 1 END, rc.id ASC",
                    &[&ancestry],
                )
                .await
                .map_err(|e| pg_err("contracted_subjects_concs", e))?
        };

        let mut best_concs: HashMap<String, (usize, ContractedSubjectItemOut)> = HashMap::new();
        for r in conc_rows {
            let concession_id: String = r.get(0);
            let concession_code: String = r.get(1);
            let concession_name: String = r.get(2);
            let contractor_id: Option<String> = r.get(3);
            let operator_cnpj: Option<String> = r.get(4);
            let root8: Option<String> = r.get(5);
            let operator_name: String = r.get(6);
            let granting_id: String = r.get(7);
            let granting_name: String = r.get(8);
            let granting_kind: String = r.get(9);
            let regulator_id: String = r.get(10);
            let dom: String = r.get(11);
            let sphere: String = r.get(12);
            let status: String = r.get(13);
            let source_name: String = r.get(14);
            let matched_tid: String = r.get(15);

            let rank = *rank_by_tid.get(matched_tid.as_str()).unwrap_or(&usize::MAX);
            let computed_root8 = crate::algedonia_repo::extract_cnpj_root_8(
                operator_cnpj.as_deref(),
                root8.as_deref(),
            );
            let label = if concession_code.trim().is_empty() {
                format!("{operator_name} ({concession_name})")
            } else {
                format!("{operator_name} ({concession_code})")
            };
            let item = ContractedSubjectItemOut {
                subject_kind: String::from("concession_operator"),
                group: ContractedSubjectGroup::ConcessionOperators,
                subject_id: concession_id.clone(),
                label,
                contract_id: None,
                contract_number: None,
                concession_id: Some(concession_id.clone()),
                concession_code: if concession_code.trim().is_empty() {
                    None
                } else {
                    Some(concession_code)
                },
                contractor_id,
                contractor_name: operator_name,
                contractor_cnpj: operator_cnpj,
                cnpj_root_8: computed_root8,
                authority_unit_id: granting_id,
                authority_unit_name: granting_name,
                authority_unit_kind: granting_kind,
                regulator_authority_id: Some(regulator_id),
                policy_domain_code: dom,
                federative_sphere: sphere,
                policy_domain_locked: true,
                federative_sphere_locked: true,
                total_value_cents: 0,
                allocation_share_ppm: 1_000_000,
                status,
                source_name,
            };
            match best_concs.get(&concession_id) {
                Some((prev_rank, _)) if *prev_rank <= rank => {}
                _ => {
                    best_concs.insert(concession_id, (rank, item));
                }
            }
        }
        let mut conc_list: Vec<(usize, ContractedSubjectItemOut)> =
            best_concs.into_values().collect();
        conc_list.sort_by(|a, b| a.1.subject_id.cmp(&b.1.subject_id));
        items.extend(conc_list.into_iter().map(|(_, it)| it));
    }

    Ok(assemble_contracted_subjects_out(territory_id, domain_filter, items))
}
