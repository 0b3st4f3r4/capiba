#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::geo::{
    LocationVerificationStatus, MAX_ACCEPTABLE_ACCURACY_M, MUNICIPALITY_MAX_RADIUS_M,
    RawDeviceCoords, level_match_radius_meters,
};
use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, INTERIOR_THRESHOLD_PPM, ReputationInput, ReputationMetrics,
    TemporalDeltas, compute_anti_shadow_reputation,
};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

use crate::comparison_repo::{
    MunicipalityComparisonItem, StateOverviewOut,
    build_all_state_metric_summaries_with_years_and_totals, build_comparison_scale_controls,
    parse_uf_from_meta, state_data_status_label,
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
    assemble_official_outcome_bundle, effective_loa_row_execution,
    summarize_loa_execution_rows,
};
use crate::ports::{
    BoxFuture, OutboxSignerContext, RegisterOfficialChannelInput, RegisterOfficialChannelOut,
    ResolvedMunicipalityOut, TerritoryStorePort,
};
use crate::reputation_repo::{
    ELIGIBLE_TIERS, MandateAttributionBreakdown, MetricTimeWindow, ReputationMetricsOut,
    ReputationProfileOut, ReputationRankingItemOut, StructuralLoadOut, TEMPORAL_DELTA_MIN_QUORUM,
    aggregate_reputation_inputs_with_created, assemble_structural_load, classify_mandate_signals,
    compute_level1_cue_from_profile, diagnostic_priority_key, format_brl_value,
    partition_matured_delta_ids, validate_mandate_status_filter,
};
use crate::territory_repo::{
    AuthorityUnitOut, AxisProvenanceSummary, CatalogMunicipalityOut, CommunityOrgOut,
    DataProvenanceEntryOut, MunicipalitySummaryOut, PolicyDomainOut, PublicFacilityOut,
    TerritoryDossierOut, TerritoryIndicatorOut, TerritoryOut, TerritoryProvenanceReportOut,
    TopMandateOut, is_synthetic_community_org,
};

use super::capital::{pg_evaluate_qsa_risk_alerts, pg_list_contracts_with_audit};
use super::ledger::pg_append_ledger_event;
use super::signals::pg_list_signals_page_filtered;
use super::vault_notif_fed::{pg_emit_outbox_event, pg_record_algedonic_notification};
use super::{PostgresCivicStore, parse_json_obj, pg_err};

pub(crate) const PG_TERRITORY_SUBTREE_SQL: &str = "WITH RECURSIVE territory_subtree(id) AS (
    SELECT id FROM territories WHERE id = $1
    UNION ALL
    SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
) SELECT id FROM territory_subtree";

pub(crate) const PG_TERRITORY_ANCESTRY_SQL: &str = "WITH RECURSIVE territory_ancestry(id, parent_id, depth) AS (
    SELECT id, parent_id, 0 FROM territories WHERE id = $1
    UNION ALL
    SELECT t.id, t.parent_id, a.depth + 1
    FROM territories t
    JOIN territory_ancestry a ON t.id = a.parent_id
    WHERE a.depth < 16
) SELECT id FROM territory_ancestry ORDER BY depth ASC";

fn row_to_pg_territory(r: &Row) -> StoreResult<TerritoryOut> {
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

fn row_to_pg_facility(r: &Row) -> StoreResult<PublicFacilityOut> {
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

fn row_to_pg_authority(r: &Row) -> StoreResult<AuthorityUnitOut> {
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

fn row_to_pg_org(r: &Row) -> StoreResult<CommunityOrgOut> {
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
            "SELECT DISTINCT s.id, s.created_at, s.updated_at, s.trust_tier
             FROM algedonic_signals s
             LEFT JOIN signal_authority_targets sat ON sat.signal_id = s.id
             WHERE (sat.mandate_id = $1 OR s.primary_authority_unit_id = $2 OR (sat.authority_unit_id = $2 AND sat.status <> 'reference_only'))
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
                "SELECT DISTINCT s.id
                 FROM algedonic_signals s
                 LEFT JOIN signal_authority_targets sat ON sat.signal_id = s.id
                 WHERE s.primary_authority_unit_id = $1
                    OR (sat.authority_unit_id = $1 AND sat.status != 'reference_only')",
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

async fn pg_compute_temporal_deltas<C: GenericClient + Sync>(
    client: &C,
    signal_ids: &[String],
    now_str: &str,
    authority_filter: Option<&str>,
    window: Option<MetricTimeWindow<'_>>,
) -> StoreResult<TemporalDeltas> {
    let min_total = (TEMPORAL_DELTA_MIN_QUORUM as usize) * 2;
    if signal_ids.len() < min_total {
        return Ok(TemporalDeltas::default());
    }
    let tiers: Vec<String> = ELIGIBLE_TIERS.iter().map(|&s| String::from(s)).collect();
    let rows = client
        .query(
            "SELECT id, sla_due_at, created_at FROM algedonic_signals
             WHERE id = ANY($1) AND trust_tier = ANY($2)
             ORDER BY created_at ASC, id ASC",
            &[&signal_ids, &tiers],
        )
        .await
        .map_err(|e| pg_err("compute_temporal_deltas", e))?;
    let ordered_rows: Vec<(String, Option<String>, String)> = rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    let Some((earlier_ids, recent_ids)) = partition_matured_delta_ids(&ordered_rows, now_str, window) else {
        return Ok(TemporalDeltas::default());
    };
    let earlier = Box::pin(pg_compute_metrics_for_signals_windowed(
        client,
        &earlier_ids,
        now_str,
        TEMPORAL_DELTA_MIN_QUORUM,
        false,
        authority_filter,
        window,
    ))
    .await?;
    let recent = Box::pin(pg_compute_metrics_for_signals_windowed(
        client,
        &recent_ids,
        now_str,
        TEMPORAL_DELTA_MIN_QUORUM,
        false,
        authority_filter,
        window,
    ))
    .await?;
    let diff = |r: Option<i64>, e: Option<i64>| match (r, e) {
        (Some(rv), Some(ev)) => Some(rv - ev),
        _ => None,
    };
    Ok(TemporalDeltas {
        resolution_confirmed_ppm: diff(
            recent.resolution_confirmed_ppm,
            earlier.resolution_confirmed_ppm,
        ),
        sla_compliance_ppm: diff(recent.sla_compliance_ppm, earlier.sla_compliance_ppm),
        response_integrity_ppm: diff(
            recent.response_integrity_ppm,
            earlier.response_integrity_ppm,
        ),
    })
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
        pg_compute_temporal_deltas(client, signal_ids, now_str, authority_filter, window).await?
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

    Ok(assemble_structural_load(
        &metrics_x10000,
        metrics,
        facilities_count_opt,
        loa_totals,
    ))
}

pub(crate) async fn pg_compute_official_outcome_bundle<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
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
            "WITH RECURSIVE territory_subtree(id) AS (
                SELECT id FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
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
            "WITH RECURSIVE territory_subtree(id) AS (
                SELECT id FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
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

    Ok(assemble_official_outcome_bundle(OfficialBundleInputs {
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
    }))
}

pub(crate) async fn pg_evaluate_official_outcome_index<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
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
        pg_compute_official_outcome_bundle(client, tid).await?.index,
    ))
}

pub(crate) async fn pg_refresh_territory_stoch_snapshot<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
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
    let oi = pg_evaluate_official_outcome_index(client, Some(territory_id)).await?;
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

async fn pg_cached_structural_load<C: GenericClient + Sync>(
    client: &C,
    cache: &mut HashMap<Option<String>, StructuralLoadOut>,
    territory_id: &Option<String>,
) -> StoreResult<StructuralLoadOut> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = pg_evaluate_structural_load(client, territory_id.as_deref()).await?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

async fn pg_cached_official_outcome<C: GenericClient + Sync>(
    client: &C,
    cache: &mut HashMap<Option<String>, Option<OfficialOutcomeIndexOut>>,
    territory_id: &Option<String>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = pg_evaluate_official_outcome_index(client, territory_id.as_deref()).await?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

async fn pg_compute_subunit_dispersion<C: GenericClient + Sync>(
    client: &C,
    entity_type: &str,
    entity_id: &str,
    now_str: &str,
) -> StoreResult<Option<Value>> {
    let (sub_rows, sub_type): (Vec<(String, String)>, &str) = match entity_type {
        "authority" => {
            let rows = client
                .query(
                    "SELECT id, name FROM public_facilities WHERE managing_authority_id = $1",
                    &[&entity_id],
                )
                .await
                .map_err(|e| pg_err("subunit_disp_auth", e))?;
            (
                rows.into_iter().map(|r| (r.get(0), r.get(1))).collect(),
                "facility",
            )
        }
        "territory" => {
            let rows = client
                .query(
                    "SELECT id, name FROM territories WHERE parent_id = $1",
                    &[&entity_id],
                )
                .await
                .map_err(|e| pg_err("subunit_disp_terr", e))?;
            (
                rows.into_iter().map(|r| (r.get(0), r.get(1))).collect(),
                "territory",
            )
        }
        _ => return Ok(None),
    };

    let mut floors: Vec<(i64, String, String)> = Vec::new();
    let mut degraded = 0_i64;
    let mut subunits_with_signals = 0_usize;
    for (sid, sname) in &sub_rows {
        let sids = pg_signal_ids_for_entity(client, sub_type, sid).await?;
        if sids.is_empty() {
            continue;
        }
        subunits_with_signals += 1;
        let m = pg_compute_metrics_for_signals(
            client,
            &sids,
            now_str,
            capiba_core::reputation::DEFAULT_MIN_QUORUM,
            false,
            None,
        )
        .await?;
        if let Some(floor) = m.leontief_floor_ppm
            && m.verdict != capiba_core::reputation::ReputationVerdict::InsufficientData
        {
            floors.push((floor, sid.clone(), sname.clone()));
            if floor < INTERIOR_THRESHOLD_PPM {
                degraded += 1;
            }
        }
    }

    Ok(Some(crate::reputation_repo::build_subunit_dispersion_json(
        sub_rows.len(),
        subunits_with_signals,
        degraded,
        &mut floors,
    )))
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
        Box::pin(async move {
            let tid = territory_id.trim();
            if tid.is_empty() {
                return Ok(None);
            }
            let client = self.client().await?;
            struct RowData {
                id: String,
                parent_id: Option<String>,
                level: String,
                name: String,
                ibge_code: Option<String>,
                centroid_lat: Option<f64>,
                centroid_lon: Option<f64>,
                metadata_json: String,
            }
            let map_row = |r: Row| RowData {
                id: r.get(0),
                parent_id: r.get(1),
                level: r.get(2),
                name: r.get(3),
                ibge_code: r.get(4),
                centroid_lat: r.get(5),
                centroid_lon: r.get(6),
                metadata_json: r.get(7),
            };

            let direct = client
                .query_opt(
                    "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                     FROM territories WHERE id = $1",
                    &[&tid],
                )
                .await
                .map_err(|e| pg_err("resolve_mun_direct", e))?
                .map(map_row);

            let found_row = match direct {
                Some(row) => Some(row),
                None if tid.len() == 7 && tid.chars().all(|c| c.is_ascii_digit()) => client
                    .query_opt(
                        "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                         FROM territories WHERE ibge_code = $1 AND level = 'municipality' LIMIT 1",
                        &[&tid],
                    )
                    .await
                    .map_err(|e| pg_err("resolve_mun_ibge", e))?
                    .map(map_row),
                None => None,
            };

            if let Some(mut cur) = found_row {
                let sub_lat = cur.centroid_lat;
                let sub_lon = cur.centroid_lon;
                for _ in 0..4 {
                    if cur.level == "municipality" || cur.level == "state" || cur.level == "country" {
                        break;
                    }
                    let Some(parent) = cur.parent_id.as_deref() else {
                        break;
                    };
                    if let Some(pr) = client
                        .query_opt(
                            "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                             FROM territories WHERE id = $1",
                            &[&parent],
                        )
                        .await
                        .map_err(|e| pg_err("resolve_mun_parent", e))?
                    {
                        cur = map_row(pr);
                    } else {
                        break;
                    }
                }

                let meta_val = serde_json::from_str::<Value>(&cur.metadata_json).ok();
                let mut uf = meta_val
                    .as_ref()
                    .and_then(|v| v.get("uf").and_then(Value::as_str))
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| s.len() == 2)
                    .or_else(|| {
                        cur.parent_id
                            .as_deref()
                            .and_then(|p| p.strip_prefix("br-"))
                            .filter(|s| s.len() == 2)
                            .map(str::to_ascii_uppercase)
                    });
                if uf.is_none() && cur.level == "state" {
                    uf = cur
                        .id
                        .strip_prefix("br-")
                        .filter(|s| s.len() == 2)
                        .map(str::to_ascii_uppercase);
                }

                let mut state_name: Option<String> = None;
                let mut region: Option<String> = None;
                let mut lat = cur.centroid_lat.or(sub_lat);
                let mut lon = cur.centroid_lon.or(sub_lon);

                if let Some(ref ibge) = cur.ibge_code
                    && let Ok(Some(cr)) = client
                        .query_opt(
                            "SELECT uf, state_name, region_name, centroid_lat, centroid_lon
                             FROM municipalities_catalog WHERE ibge_code = $1",
                            &[&ibge],
                        )
                        .await
                {
                    uf = Some(cr.get(0));
                    state_name = Some(cr.get(1));
                    region = Some(cr.get(2));
                    if lat.is_none() {
                        lat = cr.get(3);
                    }
                    if lon.is_none() {
                        lon = cr.get(4);
                    }
                }

                return Ok(Some(ResolvedMunicipalityOut {
                    requested_territory_id: tid.to_owned(),
                    municipality_id: cur.id,
                    city_name: cur.name,
                    uf,
                    state_name,
                    region,
                    ibge_code: cur.ibge_code,
                    lat,
                    lon,
                }));
            }

            if tid.len() == 7
                && tid.chars().all(|c| c.is_ascii_digit())
                && let Ok(Some(cr)) = client
                    .query_opt(
                        "SELECT name, uf, state_name, region_name, centroid_lat, centroid_lon
                         FROM municipalities_catalog WHERE ibge_code = $1",
                        &[&tid],
                    )
                    .await
            {
                let name: String = cr.get(0);
                let uf: String = cr.get(1);
                let state_name: String = cr.get(2);
                let region: String = cr.get(3);
                let c_lat: Option<f64> = cr.get(4);
                let c_lon: Option<f64> = cr.get(5);
                let mun_id = format!("br-{}-{tid}", uf.to_ascii_lowercase());
                return Ok(Some(ResolvedMunicipalityOut {
                    requested_territory_id: tid.to_owned(),
                    municipality_id: mun_id,
                    city_name: name,
                    uf: Some(uf),
                    state_name: Some(state_name),
                    region: Some(region),
                    ibge_code: Some(tid.to_owned()),
                    lat: c_lat,
                    lon: c_lon,
                }));
            }

            Ok(None)
        })
    }

    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let trow = client
                .query_opt(
                    "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                            centroid_lat, centroid_lon, metadata_json
                     FROM territories WHERE id = $1",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("dossier_terr", e))?;
            let Some(tr) = trow else {
                return Err(StoreError::NotFound(format!(
                    "Território inexistente: {territory_id}"
                )));
            };
            let territory = row_to_pg_territory(&tr)?;

            let child_rows = client
                .query(
                    "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                            centroid_lat, centroid_lon, metadata_json
                     FROM territories
                     WHERE parent_id = $1
                     ORDER BY CASE level
                         WHEN 'rpa_or_district' THEN 1
                         WHEN 'neighborhood' THEN 2
                         WHEN 'census_tract' THEN 3
                         WHEN 'custom_zone' THEN 4
                         ELSE 5
                     END, name ASC",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("dossier_children", e))?;
            let children: Vec<TerritoryOut> = child_rows
                .iter()
                .map(row_to_pg_territory)
                .collect::<StoreResult<Vec<_>>>()?;

            let ind_rows = client
                .query(
                    "SELECT metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url,
                            COALESCE(is_provisional, 0)::BIGINT, reference_period
                     FROM territory_indicators
                     WHERE territory_id = $1
                     ORDER BY metric_key ASC, reference_year DESC",
                    &[&territory_id],
                )
                .await
                .map_err(|e| pg_err("dossier_indicators", e))?;
            let mut indicators: Vec<TerritoryIndicatorOut> = ind_rows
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
                        is_provisional: r.get::<_, i64>(6) != 0,
                        reference_period: r.get(7),
                        aggregated_subdivisions_covered: None,
                        aggregated_subdivisions_total: None,
                        coverage_ratio_ppm: None,
                    }
                })
                .collect();

            // Aggregate summable descendant indicators via maximal antichain at single target_year (`DEC-111`)
            let direct_keys: HashSet<String> =
                indicators.iter().map(|i| i.metric_key.clone()).collect();
            let edge_sql = format!(
                "SELECT id, parent_id FROM territories
                 WHERE id IN ({PG_TERRITORY_SUBTREE_SQL}) AND id != $1"
            );
            let descendant_edges: Vec<(String, Option<String>)> = client
                .query(&edge_sql, &[&territory_id])
                .await
                .map_err(|e| pg_err("dossier_desc_edges", e))?
                .into_iter()
                .map(|r| (r.get(0), r.get(1)))
                .collect();
            let desc_sql = format!(
                "SELECT territory_id, metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url,
                        COALESCE(is_provisional, 0)::BIGINT
                 FROM territory_indicators
                 WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
                   AND territory_id != $1
                 ORDER BY territory_id ASC, metric_key ASC, reference_year DESC"
            );
            let raw_desc_rows: Vec<(String, String, i64, String, i64, String, Option<String>, bool)> =
                client
                    .query(&desc_sql, &[&territory_id])
                    .await
                    .map_err(|e| pg_err("dossier_desc_indicators", e))?
                    .into_iter()
                    .map(|r| {
                        (
                            r.get(0),
                            r.get(1),
                            r.get(2),
                            r.get(3),
                            r.get(4),
                            r.get(5),
                            r.get(6),
                            r.get::<_, i64>(7) != 0,
                        )
                    })
                    .collect();
            crate::territory_repo::compute_antichain_aggregated_indicators(
                &territory_id,
                &direct_keys,
                &descendant_edges,
                &raw_desc_rows,
                &mut indicators,
            );

            let fac_sql = format!(
                "SELECT id, territory_id, facility_type, managing_sphere, policy_domain_code,
                        managing_authority_id, name, address, lat, lon, source_name, metadata_json
                 FROM public_facilities
                 WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
                 ORDER BY facility_type ASC, name ASC"
            );
            let fac_rows = client
                .query(&fac_sql, &[&territory_id])
                .await
                .map_err(|e| pg_err("dossier_facilities", e))?;
            let facilities: Vec<PublicFacilityOut> = fac_rows
                .iter()
                .map(row_to_pg_facility)
                .collect::<StoreResult<Vec<_>>>()?;

            let mut facilities_by_type = BTreeMap::new();
            for f in &facilities {
                *facilities_by_type.entry(f.facility_type.clone()).or_insert(0) += 1;
            }

            let auth_sql = format!(
                "SELECT u.id, u.parent_unit_id, u.name, u.branch, u.unit_kind,
                        u.scope_level, u.can_receive_direct_dispatch, u.escalation_target_id,
                        u.sla_days, u.official_channels_json, u.active
                 FROM authority_units u
                 WHERE u.active = 1
                   AND EXISTS (
                       SELECT 1
                       FROM authority_territories at
                       WHERE at.authority_unit_id = u.id
                         AND at.territory_id IN ({PG_TERRITORY_ANCESTRY_SQL})
                   )
                 ORDER BY CASE u.scope_level
                     WHEN 'sub_municipal' THEN 1
                     WHEN 'municipal' THEN 2
                     WHEN 'state' THEN 3
                     ELSE 4
                 END, u.name ASC"
            );
            let auth_rows = client
                .query(&auth_sql, &[&territory_id])
                .await
                .map_err(|e| pg_err("dossier_authorities", e))?;
            let authorities: Vec<AuthorityUnitOut> = auth_rows
                .iter()
                .map(row_to_pg_authority)
                .collect::<StoreResult<Vec<_>>>()?;

            let org_sql = format!(
                "SELECT id, name, territory_id, org_type, verification_status, contact_public_json, created_at, public_key_pem
                 FROM community_orgs
                 WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
                 ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC"
            );
            let org_rows = client
                .query(&org_sql, &[&territory_id])
                .await
                .map_err(|e| pg_err("dossier_orgs", e))?;
            let community_orgs: Vec<CommunityOrgOut> = org_rows
                .iter()
                .map(row_to_pg_org)
                .collect::<StoreResult<Vec<_>>>()?;

            let anomaly_sql = format!(
                "SELECT COUNT(*)::BIGINT FROM algedonic_signals
                 WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
                   AND trust_tier = 'flagged_anomaly'"
            );
            let flagged_anomaly_count: i64 = client
                .query_one(&anomaly_sql, &[&territory_id])
                .await
                .map_err(|e| pg_err("dossier_anomaly_cnt", e))?
                .get(0);

            let (signals, _) =
                pg_list_signals_page_filtered(&client, Some(territory_id), None, None, None, true, 50, 0)
                    .await?;

            let is_sub_municipal = matches!(
                territory.level.as_str(),
                "rpa_or_district" | "neighborhood" | "census_tract" | "custom_zone"
            );
            let data_resolution_note =
                if is_sub_municipal && facilities.is_empty() && indicators.is_empty() {
                    Some(String::from(
                        "Dados agregados no município (sem geocodificação de setor)",
                    ))
                } else {
                    None
                };

            Ok(TerritoryDossierOut {
                territory,
                children,
                indicators,
                facilities_by_type,
                facilities,
                authorities,
                community_orgs,
                signals,
                flagged_anomaly_count,
                data_resolution_note,
            })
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
                    "territory_id IN (WITH RECURSIVE territory_subtree(id) AS (
                        SELECT id FROM territories WHERE id = ${}
                        UNION ALL
                        SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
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
        Box::pin(async move {
            let client = self.client().await?;
            let base_rows = client
                .query(
                    "SELECT DISTINCT m.id, m.parent_id, m.name, m.ibge_code, m.centroid_lat, m.centroid_lon, m.metadata_json
                     FROM authority_territories at
                     JOIN territories m ON m.id = at.territory_id
                     WHERE m.level = 'municipality'
                     ORDER BY m.name ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_base", e))?;
            if base_rows.is_empty() {
                return Ok(Vec::new());
            }

            let mut sub_to_mun: HashMap<String, String> = HashMap::new();
            let mut sub_cnt_by_mun: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_rpa", e))?
            {
                let id: String = r.get(0);
                let pid: String = r.get(1);
                *sub_cnt_by_mun.entry(pid.clone()).or_insert(0) += 1;
                sub_to_mun.insert(id, pid);
            }

            let mut nb_cnt_by_mun: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT parent_id, COUNT(*)::BIGINT FROM territories WHERE level = 'neighborhood' AND parent_id IS NOT NULL GROUP BY parent_id",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_nb", e))?
            {
                let pid: String = r.get(0);
                let cnt: i64 = r.get(1);
                let mun = sub_to_mun.get(&pid).cloned().unwrap_or(pid);
                *nb_cnt_by_mun.entry(mun).or_insert(0) += cnt;
            }

            let mut fac_cnt_by_mun: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
                     FROM public_facilities f
                     JOIN territories t ON t.id = f.territory_id
                     WHERE (f.facility_type NOT IN ('school', 'daycare')
                            OR COALESCE(CASE WHEN f.metadata_json LIKE '{%' THEN (f.metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))
                     GROUP BY t.id, t.level, t.parent_id",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_fac", e))?
            {
                let tid: String = r.get(0);
                let lvl: String = r.get(1);
                let pid: Option<String> = r.get(2);
                let cnt: i64 = r.get(3);
                let mun = if lvl == "municipality" {
                    tid
                } else if let Some(p) = pid {
                    sub_to_mun.get(&p).cloned().unwrap_or(p)
                } else {
                    tid
                };
                *fac_cnt_by_mun.entry(mun).or_insert(0) += cnt;
            }

            let mut sig_cnt_by_mun: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
                     FROM algedonic_signals s
                     JOIN territories t ON t.id = s.territory_id
                     GROUP BY t.id, t.level, t.parent_id",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_sig", e))?
            {
                let tid: String = r.get(0);
                let lvl: String = r.get(1);
                let pid: Option<String> = r.get(2);
                let cnt: i64 = r.get(3);
                let mun = if lvl == "municipality" {
                    tid
                } else if let Some(p) = pid {
                    sub_to_mun.get(&p).cloned().unwrap_or(p)
                } else {
                    tid
                };
                *sig_cnt_by_mun.entry(mun).or_insert(0) += cnt;
            }

            let mut pop_by_mun: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT ti.territory_id, (ti.metric_value_x10000 + 5000) / 10000
                     FROM territory_indicators ti
                     JOIN territories t ON t.id = ti.territory_id
                     WHERE t.level = 'municipality' AND ti.metric_key = 'populacao_total'
                     ORDER BY ti.reference_year ASC, ti.updated_at ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("list_active_muns_pop", e))?
            {
                pop_by_mun.insert(r.get(0), r.get(1));
            }

            let mut out = Vec::with_capacity(base_rows.len());
            for r in base_rows {
                let id: String = r.get(0);
                let parent_id: Option<String> = r.get(1);
                let name: String = r.get(2);
                let ibge_code: Option<String> = r.get(3);
                let clat: Option<f64> = r.get(4);
                let clon: Option<f64> = r.get(5);
                let meta_raw: Option<String> = r.get(6);
                let meta = parse_json_obj(meta_raw);
                let uf = meta
                    .get("uf")
                    .and_then(Value::as_str)
                    .map(str::to_uppercase)
                    .or_else(|| {
                        parent_id
                            .as_deref()
                            .and_then(|p| p.strip_prefix("br-"))
                            .map(str::to_uppercase)
                    })
                    .unwrap_or_else(|| String::from("BR"));

                let subregions_count = sub_cnt_by_mun.get(&id).copied().unwrap_or(0);
                let neighborhoods_count = nb_cnt_by_mun.get(&id).copied().unwrap_or(0);
                let facilities_count = fac_cnt_by_mun.get(&id).copied().unwrap_or(0);
                let signals_count = sig_cnt_by_mun.get(&id).copied().unwrap_or(0);
                let population = pop_by_mun.get(&id).copied();

                out.push(MunicipalitySummaryOut {
                    id,
                    parent_id,
                    name,
                    uf,
                    ibge_code,
                    centroid_lat: clat,
                    centroid_lon: clon,
                    population,
                    subregions_count,
                    neighborhoods_count,
                    facilities_count,
                    signals_count,
                    metadata: meta,
                });
            }
            out.sort_by(|a, b| {
                b.population
                    .cmp(&a.population)
                    .then_with(|| a.name.cmp(&b.name))
            });
            Ok(out)
        })
    }

    fn compare_municipalities<'a>(
        &'a self,
        territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalityComparisonItem>>> {
        Box::pin(async move {
            let mut seen: HashSet<String> = HashSet::new();
            let mut unique_ids: Vec<String> = Vec::new();
            for raw in territory_ids {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && seen.insert(String::from(trimmed)) {
                    unique_ids.push(String::from(trimmed));
                }
            }
            if unique_ids.is_empty() {
                return Ok(Vec::new());
            }

            let client = self.client().await?;
            let now_str = utc_now_iso();
            let mut out = Vec::with_capacity(unique_ids.len());

            for tid in unique_ids {
                let row = client
                    .query_opt(
                        "SELECT id, parent_id, name, ibge_code, metadata_json
                         FROM territories WHERE id = $1",
                        &[&tid],
                    )
                    .await
                    .map_err(|e| pg_err("compare_muns_row", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!("Município inexistente: {tid}")));
                };
                let id: String = r.get(0);
                let parent_id: Option<String> = r.get(1);
                let name: String = r.get(2);
                let ibge_code: Option<String> = r.get(3);
                let meta_raw: Option<String> = r.get(4);

                let mut uf = parse_uf_from_meta(meta_raw.as_deref(), parent_id.as_deref());
                if uf == "BR"
                    && let Some(ref pid) = parent_id
                {
                    let pmeta: Option<String> = client
                        .query_opt(
                            "SELECT metadata_json FROM territories WHERE id = $1",
                            &[&pid],
                        )
                        .await
                        .map_err(|e| pg_err("compare_muns_parent_meta", e))?
                        .map(|pr| pr.get(0));
                    uf = parse_uf_from_meta(pmeta.as_deref(), Some(pid.as_str()));
                }

                let sids = pg_signal_ids_for_entity(&client, "territory", &id).await?;
                let rep_metrics: ReputationMetricsOut = pg_compute_metrics_for_signals(
                    &client,
                    &sids,
                    &now_str,
                    DEFAULT_MIN_QUORUM,
                    true,
                    None,
                )
                .await?
                .into();

                let bundle = pg_compute_official_outcome_bundle(&client, &id).await?;
                let cnt_row = client
                    .query_one(
                        "WITH RECURSIVE territory_subtree(id) AS (
                            SELECT id FROM territories WHERE id = $1
                            UNION ALL
                            SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
                         )
                         SELECT
                            (SELECT COUNT(*)::BIGINT FROM public_contracts WHERE territory_id IN (SELECT id FROM territory_subtree)),
                            (SELECT COUNT(*)::BIGINT FROM parliamentary_amendments WHERE territory_id IN (SELECT id FROM territory_subtree)),
                            (SELECT COUNT(*)::BIGINT FROM public_facilities
                             WHERE territory_id IN (SELECT id FROM territory_subtree)
                               AND (facility_type NOT IN ('school', 'daycare')
                                    OR COALESCE(CASE WHEN metadata_json LIKE '{%' THEN (metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta')))",
                        &[&id],
                    )
                    .await
                    .map_err(|e| pg_err("compare_muns_counts", e))?;
                let pncp_contracts_count: i64 = cnt_row.get(0);
                let amendments_count: i64 = cnt_row.get(1);
                let facilities_count: i64 = cnt_row.get(2);
                let qsa_alerts_count =
                    pg_evaluate_qsa_risk_alerts(&client, Some(&id)).await?.len() as i64;

                let ind = &bundle.index.indicators;
                let data_status_label = state_data_status_label(
                    i64::from(bundle.index.ingested_sources),
                    i64::from(bundle.index.measured_zero_sources),
                );
                let (
                    population_total,
                    population_size_tier,
                    loa_paid_per_capita_brl,
                    indicator_vintages,
                ) = build_comparison_scale_controls(&bundle.index, bundle.loa_paid_brl);
                out.push(MunicipalityComparisonItem {
                    id,
                    name,
                    uf,
                    ibge_code,
                    civic_responsiveness_score: rep_metrics.leontief_floor_pct,
                    civic_responsiveness_verdict: rep_metrics.verdict,
                    civic_responsiveness_verdict_label: rep_metrics.verdict_label,
                    signals_count: rep_metrics.total_signals,
                    ideb_anos_iniciais: ind.ideb_anos_iniciais,
                    ideb_anos_finais: ind.ideb_anos_finais,
                    taxa_mortalidade_infantil: ind.taxa_mortalidade_infantil,
                    saneamento_adequado_pct: ind.saneamento_adequado_pct,
                    taxa_alfabetizacao_pct: ind.taxa_alfabetizacao_pct,
                    renda_domiciliar_per_capita_brl: ind.renda_domiciliar_per_capita_brl,
                    pib_per_capita_brl: ind.pib_per_capita_brl,
                    loa_authorized_brl: bundle.loa_authorized_brl,
                    loa_paid_brl: bundle.loa_paid_brl,
                    pncp_contracts_count,
                    amendments_count,
                    qsa_alerts_count,
                    facilities_count,
                    ingested_sources: bundle.index.ingested_sources,
                    measured_zero_sources: bundle.index.measured_zero_sources,
                    inapplicable_sources: bundle.index.inapplicable_sources,
                    entity_omissions_verified: bundle.index.entity_omissions_verified,
                    pending_connectors: bundle.index.pending_connectors,
                    unavailable_sources: bundle.index.unavailable_sources,
                    data_status_label,
                    source_statuses: bundle.source_statuses,
                    epistemic_blind_spot: bundle.index.epistemic_blind_spot.clone(),
                    official_outcome_index: bundle.index,
                    population_total,
                    population_size_tier,
                    loa_paid_per_capita_brl,
                    indicator_vintages,
                });
            }
            Ok(out)
        })
    }

    fn get_states_overview<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<StateOverviewOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let state_rows = client
                .query(
                    "SELECT s.id, s.name, s.metadata_json,
                            COUNT(m.id)::BIGINT AS total_mun,
                            COALESCE(SUM(CASE
                                WHEN m.id IS NOT NULL
                                 AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)
                                THEN 1 ELSE 0
                            END), 0)::BIGINT AS active_mun
                     FROM territories s
                     LEFT JOIN territories m ON m.parent_id = s.id AND m.level = 'municipality'
                     WHERE s.level = 'state'
                     GROUP BY s.id, s.name, s.metadata_json
                     ORDER BY s.name ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_base", e))?;
            if state_rows.is_empty() {
                return Ok(Vec::new());
            }

            let mut mun_to_state: HashMap<String, String> = HashMap::new();
            for r in client
                .query(
                    "SELECT id, parent_id FROM territories WHERE level = 'municipality' AND parent_id IS NOT NULL",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_mun", e))?
            {
                mun_to_state.insert(r.get(0), r.get(1));
            }

            let mut sub_to_mun: HashMap<String, String> = HashMap::new();
            for r in client
                .query(
                    "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_sub", e))?
            {
                sub_to_mun.insert(r.get(0), r.get(1));
            }

            let mut fac_by_state: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
                     FROM public_facilities f
                     JOIN territories t ON t.id = f.territory_id
                     WHERE (f.facility_type NOT IN ('school', 'daycare')
                            OR COALESCE(CASE WHEN f.metadata_json LIKE '{%' THEN (f.metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))
                     GROUP BY t.id, t.level, t.parent_id",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_fac", e))?
            {
                let tid: String = r.get(0);
                let lvl: String = r.get(1);
                let pid: Option<String> = r.get(2);
                let cnt: i64 = r.get(3);
                let state_id = match lvl.as_str() {
                    "state" => Some(tid),
                    "municipality" => mun_to_state.get(&tid).cloned(),
                    "rpa_or_district" => pid.as_deref().and_then(|p| mun_to_state.get(p).cloned()),
                    _ => pid.as_deref().and_then(|p| {
                        let mun = sub_to_mun.get(p).map(String::as_str).unwrap_or(p);
                        mun_to_state.get(mun).cloned()
                    }),
                };
                if let Some(sid) = state_id {
                    *fac_by_state.entry(sid).or_insert(0) += cnt;
                }
            }

            let ind_rows: Vec<(String, String, String, String, i64, Option<i64>)> = client
                .query(
                    "SELECT m.parent_id, m.id, m.name, latest.metric_key, latest.metric_value_x10000, latest.reference_year::BIGINT
                     FROM (
                         SELECT DISTINCT ON (territory_id, metric_key)
                                territory_id, metric_key, metric_value_x10000, reference_year
                         FROM territory_indicators
                         WHERE metric_key IN ('ideb_anos_iniciais', 'ideb_anos_finais', 'renda_domiciliar_per_capita_brl', 'populacao_total')
                         ORDER BY territory_id, metric_key, reference_year DESC, updated_at DESC, id DESC
                     ) latest
                     JOIN territories m ON m.id = latest.territory_id AND m.level = 'municipality'
                     WHERE m.parent_id IS NOT NULL",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_avg", e))?
                .into_iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5)))
                .collect();
            let totals_by_state: HashMap<String, i64> = state_rows
                .iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(3)))
                .collect();
            let (ideb_summaries, ideb_finais_summaries, renda_summaries) =
                build_all_state_metric_summaries_with_years_and_totals(&ind_rows, &totals_by_state);

            let mut ingested_by_state: HashMap<String, i64> = HashMap::new();
            let mut zero_by_state: HashMap<String, i64> = HashMap::new();
            let mut inapp_by_state: HashMap<String, i64> = HashMap::new();
            let mut omissions_by_state: HashMap<String, i64> = HashMap::new();
            let mut pending_by_state: HashMap<String, i64> = HashMap::new();
            let mut unavail_by_state: HashMap<String, i64> = HashMap::new();
            for r in client
                .query(
                    "SELECT t.id, t.level, t.parent_id, p.status, COUNT(*)::BIGINT
                     FROM territory_data_provenance p
                     JOIN territories t ON t.id = p.territory_id
                     GROUP BY t.id, t.level, t.parent_id, p.status",
                    &[],
                )
                .await
                .map_err(|e| pg_err("states_overview_prov", e))?
            {
                let tid: String = r.get(0);
                let lvl: String = r.get(1);
                let pid: Option<String> = r.get(2);
                let status: String = r.get(3);
                let cnt: i64 = r.get(4);
                let state_id = match lvl.as_str() {
                    "state" => Some(tid),
                    "municipality" => pid.or_else(|| mun_to_state.get(&tid).cloned()),
                    _ => None,
                };
                if let Some(sid) = state_id {
                    match status.as_str() {
                        "ingested" => *ingested_by_state.entry(sid).or_insert(0) += cnt,
                        "measured_zero" => *zero_by_state.entry(sid).or_insert(0) += cnt,
                        "inapplicable" => *inapp_by_state.entry(sid).or_insert(0) += cnt,
                        "entity_omission_verified" => {
                            *omissions_by_state.entry(sid).or_insert(0) += cnt;
                        }
                        "connector_pending" => *pending_by_state.entry(sid).or_insert(0) += cnt,
                        "source_unavailable" => *unavail_by_state.entry(sid).or_insert(0) += cnt,
                        _ => {}
                    }
                }
            }

            let mut out = Vec::with_capacity(state_rows.len());
            for r in state_rows {
                let id: String = r.get(0);
                let name: String = r.get(1);
                let meta_raw: Option<String> = r.get(2);
                let total_mun: i64 = r.get(3);
                let active_mun: i64 = r.get(4);
                let uf = parse_uf_from_meta(meta_raw.as_deref(), Some(&id));
                let ideb_iniciais_summary = ideb_summaries.get(&id).cloned();
                let ideb_finais_summary = ideb_finais_summaries.get(&id).cloned();
                let renda_per_capita_summary = renda_summaries.get(&id).cloned();
                let avg_ideb_iniciais = ideb_iniciais_summary
                    .as_ref()
                    .and_then(|s| s.unweighted_mean);
                let avg_ideb_finais = ideb_finais_summary
                    .as_ref()
                    .and_then(|s| s.unweighted_mean);
                let avg_renda_per_capita_brl = renda_per_capita_summary
                    .as_ref()
                    .and_then(|s| s.unweighted_mean);
                let ingested_sources = ingested_by_state.get(&id).copied().unwrap_or(0);
                let measured_zero_sources = zero_by_state.get(&id).copied().unwrap_or(0);
                let inapplicable_sources = inapp_by_state.get(&id).copied().unwrap_or(0);
                let entity_omissions_verified = omissions_by_state.get(&id).copied().unwrap_or(0);
                let pending_connectors = pending_by_state.get(&id).copied().unwrap_or(0);
                let unavailable_sources = unavail_by_state.get(&id).copied().unwrap_or(0);
                let data_status_label =
                    state_data_status_label(ingested_sources, measured_zero_sources);
                out.push(StateOverviewOut {
                    facilities_count: fac_by_state.get(&id).copied().unwrap_or(0),
                    avg_ideb_iniciais,
                    avg_ideb_finais,
                    avg_renda_per_capita_brl,
                    ideb_iniciais_summary,
                    ideb_finais_summary,
                    renda_per_capita_summary,
                    ingested_sources,
                    entity_omissions_verified,
                    measured_zero_sources,
                    inapplicable_sources,
                    pending_connectors,
                    unavailable_sources,
                    data_status_label,
                    state_id: id,
                    uf,
                    name,
                    total_municipalities: total_mun,
                    active_municipalities: active_mun,
                });
            }
            Ok(out)
        })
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

            let mut sql = String::from(
                "SELECT c.ibge_code, c.name, c.uf, c.state_name, c.region_name,
                        c.centroid_lat, c.centroid_lon,
                        CASE
                          WHEN t.id IS NOT NULL
                           AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = t.id)
                          THEN t.id
                        END AS active_tid,
                        (SELECT (ti.metric_value_x10000 + 5000) / 10000
                         FROM territory_indicators ti
                         WHERE ti.territory_id = t.id
                           AND ti.metric_key = 'populacao_total'
                         ORDER BY ti.reference_year DESC, ti.updated_at DESC
                         LIMIT 1) AS population
                 FROM municipalities_catalog c
                 LEFT JOIN territories t
                   ON t.id = (
                     SELECT t2.id FROM territories t2
                     WHERE t2.ibge_code = c.ibge_code AND t2.level = 'municipality'
                     LIMIT 1
                   )",
            );
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            if let Some(ref q) = norm_q {
                bind.push(q.clone());
                let peq = bind.len();
                bind.push(format!("{q}%"));
                let ppre = bind.len();
                let plim = bind.len() + 1;
                sql.push_str(&format!(
                    " ORDER BY CASE WHEN c.normalized_name = ${peq} THEN 0 WHEN c.normalized_name LIKE ${ppre} THEN 1 ELSE 2 END,
                      COALESCE(population, -1) DESC,
                      c.name ASC LIMIT ${plim}"
                ));
            } else {
                let plim = bind.len() + 1;
                sql.push_str(&format!(
                    " ORDER BY COALESCE(population, -1) DESC, c.name ASC LIMIT ${plim}"
                ));
            }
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
        mandate_status: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>> {
        Box::pin(async move {
            let resolved_mandate_status = validate_mandate_status_filter(mandate_status)?;
            if !matches!(
                entity_type,
                "authority" | "facility" | "territory" | "mandate" | "contractor"
            ) {
                return Err(StoreError::BadRequest(String::from(
                    "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
                )));
            }
            let client = self.client().await?;
            let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
            let now_str = utc_now_iso();
            let q_like = query
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("%{}%", s.to_lowercase()));
            let scope_id_opt = territory_scope_id.map(str::trim).filter(|s| !s.is_empty());

            let allowed_scope: Option<HashSet<String>> = if let Some(scope_id) = scope_id_opt
                && matches!(entity_type, "authority" | "mandate" | "contractor")
            {
                let mut allowed: HashSet<String> = pg_get_territory_descendants(&client, scope_id)
                    .await?
                    .into_iter()
                    .collect();
                if let Ok(anc) = pg_get_territory_ancestry(&client, scope_id).await {
                    for a in anc {
                        allowed.insert(a);
                    }
                }
                Some(allowed)
            } else {
                None
            };

            let mut load_cache: HashMap<Option<String>, StructuralLoadOut> = HashMap::new();
            let mut outcome_cache: HashMap<Option<String>, Option<OfficialOutcomeIndexOut>> =
                HashMap::new();
            let mut items: Vec<ReputationRankingItemOut> = Vec::new();

            match entity_type {
                "authority" => {
                    let mut sql = String::from(
                        "SELECT u.id, u.name, u.branch, u.unit_kind, u.scope_level,
                                (SELECT at.territory_id
                                 FROM authority_territories at
                                 JOIN territories t ON t.id = at.territory_id
                                 WHERE at.authority_unit_id = u.id
                                 ORDER BY CASE t.level
                                     WHEN 'municipality' THEN 0
                                     WHEN 'rpa_or_district' THEN 1
                                     WHEN 'neighborhood' THEN 2
                                     WHEN 'state' THEN 3
                                     ELSE 4
                                 END
                                 LIMIT 1) AS primary_territory_id
                         FROM authority_units u
                         WHERE u.active = 1 AND u.can_receive_direct_dispatch = 1",
                    );
                    let mut bind: Vec<String> = Vec::new();
                    if let Some(scope_id) = scope_id_opt {
                        bind.push(scope_id.to_owned());
                        let p = bind.len();
                        sql.push_str(&format!(
                            " AND EXISTS (SELECT 1 FROM authority_territories at2 WHERE at2.authority_unit_id = u.id AND (
                                at2.territory_id IN (WITH RECURSIVE ts(id) AS (SELECT id FROM territories WHERE id = ${p} UNION ALL SELECT t.id FROM territories t JOIN ts s ON t.parent_id = s.id) SELECT id FROM ts)
                                OR at2.territory_id IN (WITH RECURSIVE ta(id, parent_id, depth) AS (SELECT id, parent_id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t.id, t.parent_id, a.depth + 1 FROM territories t JOIN ta a ON t.id = a.parent_id WHERE a.depth < 16) SELECT id FROM ta)
                            ))"
                        ));
                    }
                    if let Some(ref ql) = q_like {
                        bind.push(ql.clone());
                        sql.push_str(&format!(" AND LOWER(u.name) LIKE ${}", bind.len()));
                    }
                    sql.push_str(" ORDER BY u.name ASC");
                    if scope_id_opt.is_none() {
                        sql.push_str(" LIMIT 250");
                    }
                    let params: Vec<&(dyn ToSql + Sync)> =
                        bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                    let rows = client
                        .query(&sql, &params)
                        .await
                        .map_err(|e| pg_err("rankings_authority", e))?;
                    for r in rows {
                        let id: String = r.get(0);
                        let name: String = r.get(1);
                        let branch: String = r.get(2);
                        let kind: String = r.get(3);
                        let scope: String = r.get(4);
                        let pterr: Option<String> = r.get(5);
                        if let Some(ref allowed) = allowed_scope
                            && !pterr.as_deref().is_some_and(|tid| allowed.contains(tid))
                        {
                            continue;
                        }
                        let sids = pg_signal_ids_for_entity(&client, "authority", &id).await?;
                        let m = pg_compute_metrics_for_signals(
                            &client,
                            &sids,
                            &now_str,
                            mq,
                            true,
                            Some(&id),
                        )
                        .await?;
                        let load = pg_cached_structural_load(&client, &mut load_cache, &pterr).await?;
                        let outcome =
                            pg_cached_official_outcome(&client, &mut outcome_cache, &pterr).await?;
                        let rep: ReputationMetricsOut = m.into();
                        let packed =
                            compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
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
                }
                "facility" => {
                    let mut sql = String::from(
                        "SELECT f.id, f.name, f.facility_type, f.managing_sphere, f.territory_id,
                                t.name AS territory_name
                         FROM public_facilities f
                         LEFT JOIN territories t ON t.id = f.territory_id",
                    );
                    let mut clauses: Vec<String> = Vec::new();
                    let mut bind: Vec<String> = Vec::new();
                    if let Some(scope_id) = scope_id_opt {
                        bind.push(scope_id.to_owned());
                        let p = bind.len();
                        clauses.push(format!(
                            "f.territory_id IN (WITH RECURSIVE ts(id) AS (SELECT id FROM territories WHERE id = ${p} UNION ALL SELECT t2.id FROM territories t2 JOIN ts s ON t2.parent_id = s.id) SELECT id FROM ts)"
                        ));
                    }
                    if let Some(ref ql) = q_like {
                        bind.push(ql.clone());
                        let p = bind.len();
                        clauses.push(format!(
                            "(LOWER(f.name) LIKE ${p} OR LOWER(COALESCE(t.name, '')) LIKE ${p})"
                        ));
                    }
                    if !clauses.is_empty() {
                        sql.push_str(" WHERE ");
                        sql.push_str(&clauses.join(" AND "));
                    }
                    sql.push_str(" ORDER BY f.name ASC");
                    if scope_id_opt.is_none() {
                        sql.push_str(" LIMIT 250");
                    }
                    let params: Vec<&(dyn ToSql + Sync)> =
                        bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                    let rows = client
                        .query(&sql, &params)
                        .await
                        .map_err(|e| pg_err("rankings_facility", e))?;
                    for r in rows {
                        let id: String = r.get(0);
                        let name: String = r.get(1);
                        let ftype: String = r.get(2);
                        let sphere: String = r.get(3);
                        let tid: String = r.get(4);
                        let tname: Option<String> = r.get(5);
                        let sids = pg_signal_ids_for_entity(&client, "facility", &id).await?;
                        let m =
                            pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                                .await?;
                        let tid_opt = Some(tid.clone());
                        let load =
                            pg_cached_structural_load(&client, &mut load_cache, &tid_opt).await?;
                        let loc = tname.unwrap_or_else(|| tid.clone());
                        let rep: ReputationMetricsOut = m.into();
                        let packed = compute_level1_cue_from_profile(&rep, None).pack();
                        items.push(ReputationRankingItemOut {
                            entity_type: String::from("facility"),
                            entity_id: id,
                            name,
                            subtitle: format!("{ftype} ({sphere}) · {loc}"),
                            territory_id: tid_opt,
                            reputation: rep,
                            structural_load: load,
                            official_outcome_index: None,
                            disclosure_level1_packed_byte: packed,
                        });
                    }
                }
                "territory" => {
                    let mut snap_sql = String::from(
                        "SELECT territory_id, territory_name, territory_level
                         FROM territory_stoch_snapshots
                         WHERE 1=1",
                    );
                    let mut snap_bind: Vec<String> = Vec::new();
                    if let Some(scope_id) = scope_id_opt {
                        snap_bind.push(scope_id.to_owned());
                        let p = snap_bind.len();
                        snap_sql.push_str(&format!(
                            " AND territory_id IN (WITH RECURSIVE ts(id) AS (SELECT id FROM territories WHERE id = ${p} UNION ALL SELECT t.id FROM territories t JOIN ts s ON t.parent_id = s.id) SELECT id FROM ts)"
                        ));
                    }
                    if let Some(ref ql) = q_like {
                        snap_bind.push(ql.clone());
                        snap_sql.push_str(&format!(
                            " AND LOWER(territory_name) LIKE ${}",
                            snap_bind.len()
                        ));
                    }
                    let plim = snap_bind.len() + 1;
                    snap_sql.push_str(&format!(
                        " ORDER BY critical_vital_alert DESC, opacity_alert DESC, blind_spot_warning DESC,
                                   CASE reputation_verdict
                                       WHEN 'collapse' THEN 0
                                       WHEN 'boundary' THEN 1
                                       WHEN 'insufficient_data' THEN 2
                                       ELSE 3
                                   END ASC,
                                   territory_name ASC
                          LIMIT ${plim}"
                    ));
                    let snap_lim = (limit.max(1) * 2) as i64;
                    let mut snap_params: Vec<&(dyn ToSql + Sync)> =
                        snap_bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                    snap_params.push(&snap_lim);
                    let snap_rows = client
                        .query(&snap_sql, &snap_params)
                        .await
                        .map_err(|e| pg_err("rankings_terr_snap", e))?;

                    let rows: Vec<(String, String, String)> = if !snap_rows.is_empty() {
                        snap_rows
                            .into_iter()
                            .map(|r| (r.get(0), r.get(1), r.get(2)))
                            .collect()
                    } else {
                        let mut sql = String::from(
                            "SELECT id, name, level
                             FROM territories
                             WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')",
                        );
                        let mut bind: Vec<String> = Vec::new();
                        if let Some(scope_id) = scope_id_opt {
                            bind.push(scope_id.to_owned());
                            let p = bind.len();
                            sql.push_str(&format!(
                                " AND id IN (WITH RECURSIVE ts(id) AS (SELECT id FROM territories WHERE id = ${p} UNION ALL SELECT t.id FROM territories t JOIN ts s ON t.parent_id = s.id) SELECT id FROM ts)"
                            ));
                        } else {
                            sql.push_str(
                                " AND (level != 'municipality' OR EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = territories.id))",
                            );
                        }
                        if let Some(ref ql) = q_like {
                            bind.push(ql.clone());
                            sql.push_str(&format!(" AND LOWER(name) LIKE ${}", bind.len()));
                        }
                        sql.push_str(
                            " ORDER BY CASE level WHEN 'municipality' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END,
                                       (SELECT COUNT(*) FROM algedonic_signals s WHERE s.territory_id = territories.id) DESC,
                                       name ASC LIMIT 250",
                        );
                        let params: Vec<&(dyn ToSql + Sync)> =
                            bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                        client
                            .query(&sql, &params)
                            .await
                            .map_err(|e| pg_err("rankings_terr_fallback", e))?
                            .into_iter()
                            .map(|r| (r.get(0), r.get(1), r.get(2)))
                            .collect()
                    };

                    for (id, name, level) in rows {
                        let sids = pg_signal_ids_for_entity(&client, "territory", &id).await?;
                        let m =
                            pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                                .await?;
                        let tid_opt = Some(id.clone());
                        let load =
                            pg_cached_structural_load(&client, &mut load_cache, &tid_opt).await?;
                        let outcome =
                            pg_cached_official_outcome(&client, &mut outcome_cache, &tid_opt)
                                .await?;
                        let rep: ReputationMetricsOut = m.into();
                        let packed =
                            compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                        items.push(ReputationRankingItemOut {
                            entity_type: String::from("territory"),
                            entity_id: id,
                            name,
                            subtitle: level,
                            territory_id: tid_opt,
                            reputation: rep,
                            structural_load: load,
                            official_outcome_index: outcome,
                            disclosure_level1_packed_byte: packed,
                        });
                    }
                }
                "mandate" => {
                    let mut sql = String::from(
                        "SELECT m.id, m.holder_name, m.role_title, m.party_acronym, m.status,
                                u.name AS office_name,
                                (SELECT v.territory_id FROM mandate_territory_votes v
                                 WHERE v.mandate_id = m.id ORDER BY v.nominal_votes DESC LIMIT 1) AS top_territory_id
                         FROM mandates m
                         JOIN authority_units u ON u.id = m.authority_unit_id",
                    );
                    let mut clauses: Vec<String> = Vec::new();
                    let mut bind: Vec<String> = Vec::new();
                    if let Some(st) = resolved_mandate_status {
                        bind.push(String::from(st));
                        clauses.push(format!("m.status = ${}", bind.len()));
                    }
                    if let Some(ref ql) = q_like {
                        bind.push(ql.clone());
                        let p = bind.len();
                        clauses.push(format!(
                            "(LOWER(m.holder_name) LIKE ${p} OR LOWER(u.name) LIKE ${p})"
                        ));
                    }
                    if !clauses.is_empty() {
                        sql.push_str(" WHERE ");
                        sql.push_str(&clauses.join(" AND "));
                    }
                    sql.push_str(" ORDER BY m.holder_name ASC");
                    if allowed_scope.is_none() {
                        sql.push_str(" LIMIT 250");
                    }
                    let params: Vec<&(dyn ToSql + Sync)> =
                        bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                    let rows = client
                        .query(&sql, &params)
                        .await
                        .map_err(|e| pg_err("rankings_mandate", e))?;
                    for r in rows {
                        let id: String = r.get(0);
                        let holder: String = r.get(1);
                        let role_title: String = r.get(2);
                        let party: Option<String> = r.get(3);
                        let status: String = r.get(4);
                        let office: String = r.get(5);
                        let top_terr: Option<String> = r.get(6);
                        if let Some(ref allowed) = allowed_scope
                            && !top_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                        {
                            continue;
                        }
                        let attr =
                            pg_resolve_mandate_signals_and_attribution(&client, &id, &now_str)
                                .await?;
                        let m = if let Some(ref b) = attr {
                            let win = MetricTimeWindow {
                                start_iso: &b.term_start,
                                end_iso: &b.effective_window_end,
                            };
                            pg_compute_metrics_for_signals_windowed(
                                &client,
                                &b.signal_ids,
                                &now_str,
                                mq,
                                true,
                                Some(&b.authority_unit_id),
                                Some(win),
                            )
                            .await?
                        } else {
                            pg_compute_metrics_for_signals(&client, &[], &now_str, mq, true, None)
                                .await?
                        };
                        let load =
                            pg_cached_structural_load(&client, &mut load_cache, &top_terr).await?;
                        let display_name = match party {
                            Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                            _ => holder,
                        };
                        let status_badge = match status.as_str() {
                            "ended" => " · encerrado",
                            "suspended" => " · suspenso",
                            _ => "",
                        };
                        let rep: ReputationMetricsOut = m.into();
                        let packed = compute_level1_cue_from_profile(&rep, None).pack();
                        items.push(ReputationRankingItemOut {
                            entity_type: String::from("mandate"),
                            entity_id: id,
                            name: display_name,
                            subtitle: format!("{role_title} · {office}{status_badge}"),
                            territory_id: top_terr,
                            reputation: rep,
                            structural_load: load,
                            official_outcome_index: None,
                            disclosure_level1_packed_byte: packed,
                        });
                    }
                }
                "contractor" => {
                    let mut sql =
                        String::from("SELECT id, cnpj, legal_name, trade_name FROM contractors");
                    let mut bind: Vec<String> = Vec::new();
                    if let Some(ref ql) = q_like {
                        bind.push(ql.clone());
                        let p = bind.len();
                        sql.push_str(&format!(
                            " WHERE LOWER(legal_name) LIKE ${p} OR LOWER(COALESCE(trade_name, '')) LIKE ${p} OR cnpj LIKE ${p}"
                        ));
                    }
                    sql.push_str(" ORDER BY legal_name ASC");
                    let params: Vec<&(dyn ToSql + Sync)> =
                        bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                    let rows = client
                        .query(&sql, &params)
                        .await
                        .map_err(|e| pg_err("rankings_contractor", e))?;
                    for r in rows {
                        let cid: String = r.get(0);
                        let cnpj: String = r.get(1);
                        let legal_name: String = r.get(2);
                        let trade_name: Option<String> = r.get(3);
                        let contracts = pg_list_contracts_with_audit(
                            &client,
                            Some(&cid),
                            None,
                            None,
                            false,
                        )
                        .await?;
                        let first_terr = if let Some(ref allowed) = allowed_scope {
                            let Some(m) = contracts.iter().find(|c| allowed.contains(&c.territory_id)) else {
                                continue;
                            };
                            Some(m.territory_id.clone())
                        } else {
                            contracts.first().map(|c| c.territory_id.clone())
                        };
                        let sids = pg_signal_ids_for_entity(&client, "contractor", &cid).await?;
                        let m =
                            pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                                .await?;
                        let total_brl =
                            contracts.iter().map(|c| c.total_value_cents).sum::<i64>() as f64
                                / 100.0;
                        let paid_cents_sum = contracts.iter().map(|c| c.paid_value_cents).sum::<i64>();
                        let paid_brl = paid_cents_sum as f64 / 100.0;
                        let pncp_paid_unknown = paid_cents_sum == 0
                            && !contracts.is_empty()
                            && contracts
                                .iter()
                                .all(|c| c.source_name.to_ascii_lowercase().contains("pncp"));
                        let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                        let load =
                            pg_cached_structural_load(&client, &mut load_cache, &first_terr).await?;
                        let paid_label = if pncp_paid_unknown {
                            String::from("desembolso não informado (PNCP)")
                        } else {
                            format!("R$ {} pago", format_brl_value(paid_brl))
                        };
                        let mut sub = format!(
                            "CNPJ {cnpj} · {} contrato(s) · {paid_label} / R$ {}",
                            contracts.len(),
                            format_brl_value(total_brl)
                        );
                        if has_div {
                            sub.push_str(" · ALERTA DIVERGÊNCIA");
                        }
                        let rep: ReputationMetricsOut = m.into();
                        let packed = compute_level1_cue_from_profile(&rep, None).pack();
                        items.push(ReputationRankingItemOut {
                            entity_type: String::from("contractor"),
                            entity_id: cid,
                            name: trade_name.unwrap_or(legal_name),
                            subtitle: sub,
                            territory_id: first_terr,
                            reputation: rep,
                            structural_load: load,
                            official_outcome_index: None,
                            disclosure_level1_packed_byte: packed,
                        });
                    }
                }
                _ => unreachable!(),
            }

            items.sort_by_cached_key(diagnostic_priority_key);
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
        Box::pin(async move {
            if !matches!(
                entity_type,
                "authority" | "facility" | "territory" | "mandate" | "contractor"
            ) {
                return Err(StoreError::BadRequest(String::from(
                    "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
                )));
            }
            let client = self.client().await?;
            let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
            let now_str = utc_now_iso();

            let (name, subtitle, territory_id, mut related): (String, String, Option<String>, Value) =
                match entity_type {
                    "facility" => {
                        let row = client
                            .query_opt(
                                "SELECT f.name, f.facility_type, f.managing_sphere, f.territory_id,
                                        t.name, f.managing_authority_id, au.name, f.address, f.source_name
                                 FROM public_facilities f
                                 LEFT JOIN territories t ON t.id = f.territory_id
                                 LEFT JOIN authority_units au ON au.id = f.managing_authority_id
                                 WHERE f.id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_facility", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Equipamento inexistente: {entity_id}"
                            )));
                        };
                        let fname: String = r.get(0);
                        let ftype: String = r.get(1);
                        let sphere: String = r.get(2);
                        let tid: String = r.get(3);
                        let tname: Option<String> = r.get(4);
                        let maid: Option<String> = r.get(5);
                        let maname: Option<String> = r.get(6);
                        let addr: Option<String> = r.get(7);
                        let src: String = r.get(8);
                        let loc = tname.clone().unwrap_or_else(|| tid.clone());
                        let rel = json!({
                            "territory": { "id": tid, "name": tname },
                            "managing_authority": maid.map(|id| json!({ "id": id, "name": maname })),
                            "address": addr,
                            "source_name": src,
                        });
                        (fname, format!("{ftype} ({sphere}) · {loc}"), Some(tid), rel)
                    }
                    "authority" => {
                        let row = client
                            .query_opt(
                                "SELECT name, branch, unit_kind, scope_level, sla_days::BIGINT,
                                        can_receive_direct_dispatch::BIGINT
                                 FROM authority_units WHERE id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_auth", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Autoridade inexistente: {entity_id}"
                            )));
                        };
                        let aname: String = r.get(0);
                        let branch: String = r.get(1);
                        let kind: String = r.get(2);
                        let scope: String = r.get(3);
                        let sla_days: i64 = r.get(4);
                        let can_disp: i64 = r.get(5);

                        let terrs: Vec<Value> = client
                            .query(
                                "SELECT t.id, t.name, t.level
                                 FROM authority_territories at
                                 JOIN territories t ON t.id = at.territory_id
                                 WHERE at.authority_unit_id = $1
                                 ORDER BY CASE t.level
                                     WHEN 'municipality' THEN 0
                                     WHEN 'rpa_or_district' THEN 1
                                     WHEN 'neighborhood' THEN 2
                                     WHEN 'state' THEN 3
                                     ELSE 4
                                 END",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_auth_terrs", e))?
                            .into_iter()
                            .map(|tr| {
                                json!({
                                    "id": tr.get::<_, String>(0),
                                    "name": tr.get::<_, String>(1),
                                    "level": tr.get::<_, String>(2),
                                })
                            })
                            .collect();
                        let tid = terrs
                            .first()
                            .and_then(|v| v.get("id"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        let facs: Vec<Value> = client
                            .query(
                                "SELECT id, name, facility_type FROM public_facilities
                                 WHERE managing_authority_id = $1 LIMIT 15",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_auth_facs", e))?
                            .into_iter()
                            .map(|fr| {
                                json!({
                                    "id": fr.get::<_, String>(0),
                                    "name": fr.get::<_, String>(1),
                                    "facility_type": fr.get::<_, String>(2),
                                })
                            })
                            .collect();
                        let rel = json!({
                            "territories": terrs,
                            "managed_facilities": facs,
                            "sla_days": sla_days,
                            "can_receive_direct_dispatch": can_disp != 0,
                        });
                        (aname, format!("{branch} · {kind} · {scope}"), tid, rel)
                    }
                    "territory" => {
                        let row = client
                            .query_opt(
                                "SELECT name, level, ibge_code FROM territories WHERE id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_terr", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Território inexistente: {entity_id}"
                            )));
                        };
                        let tname: String = r.get(0);
                        let level: String = r.get(1);
                        let ibge: Option<String> = r.get(2);
                        let votes: Vec<Value> = client
                            .query(
                                "SELECT m.id, m.holder_name, m.role_title, m.party_acronym,
                                        v.nominal_votes, v.vote_share_ppm, v.election_year::BIGINT
                                 FROM mandate_territory_votes v
                                 JOIN mandates m ON m.id = v.mandate_id
                                 WHERE v.territory_id = $1 AND m.status = 'active'
                                 ORDER BY v.election_year DESC, v.nominal_votes DESC
                                 LIMIT 5",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_terr_votes", e))?
                            .into_iter()
                            .map(|vr| {
                                let share_ppm: i64 = vr.get(5);
                                json!({
                                    "mandate_id": vr.get::<_, String>(0),
                                    "holder_name": vr.get::<_, String>(1),
                                    "role_title": vr.get::<_, String>(2),
                                    "party_acronym": vr.get::<_, Option<String>>(3),
                                    "nominal_votes": vr.get::<_, i64>(4),
                                    "vote_share_ppm": share_ppm,
                                    "vote_share": (share_ppm as f64) / 1_000_000.0,
                                    "election_year": vr.get::<_, i64>(6),
                                })
                            })
                            .collect();
                        let rel = json!({
                            "ibge_code": ibge,
                            "top_tse_mandates": votes,
                        });
                        (tname, level, Some(String::from(entity_id)), rel)
                    }
                    "mandate" => {
                        let row = client
                            .query_opt(
                                "SELECT m.holder_name, m.role_title, m.party_acronym,
                                        m.authority_unit_id, u.name
                                 FROM mandates m
                                 JOIN authority_units u ON u.id = m.authority_unit_id
                                 WHERE m.id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_mandate", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Mandato inexistente: {entity_id}"
                            )));
                        };
                        let holder: String = r.get(0);
                        let role: String = r.get(1);
                        let party: Option<String> = r.get(2);
                        let auid: String = r.get(3);
                        let office: String = r.get(4);
                        let display = match party {
                            Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                            _ => holder,
                        };
                        let votes: Vec<Value> = client
                            .query(
                                "SELECT v.territory_id, t.name, v.election_year::BIGINT, v.nominal_votes, v.vote_share_ppm
                                 FROM mandate_territory_votes v
                                 JOIN territories t ON t.id = v.territory_id
                                 WHERE v.mandate_id = $1
                                 ORDER BY v.nominal_votes DESC
                                 LIMIT 6",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_mandate_votes", e))?
                            .into_iter()
                            .map(|vr| {
                                let share_ppm: i64 = vr.get(4);
                                json!({
                                    "territory_id": vr.get::<_, String>(0),
                                    "territory_name": vr.get::<_, String>(1),
                                    "election_year": vr.get::<_, i64>(2),
                                    "nominal_votes": vr.get::<_, i64>(3),
                                    "vote_share_ppm": share_ppm,
                                    "vote_share": (share_ppm as f64) / 1_000_000.0,
                                })
                            })
                            .collect();
                        let tid = votes
                            .first()
                            .and_then(|v| v.get("territory_id"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        let attr = pg_resolve_mandate_signals_and_attribution(
                            &client, entity_id, &now_str,
                        )
                        .await?;
                        let rel = json!({
                            "authority_unit_id": auid,
                            "office_name": office,
                            "tse_votes_by_territory": votes,
                            "mandate_status": attr.as_ref().map(|a| a.status.clone()),
                            "term_start": attr.as_ref().map(|a| a.term_start.clone()),
                            "term_end": attr.as_ref().and_then(|a| a.term_end.clone()),
                            "responsibility_window": attr.as_ref().map(|a| json!({
                                "start": a.term_start,
                                "end": a.effective_window_end,
                            })),
                            "attribution_breakdown": attr.as_ref().map(|a| json!({
                                "in_term_signals": a.in_term_signals,
                                "pre_term_inherited_signals": a.pre_term_inherited_signals,
                                "excluded_pre_term_closed_signals": a.excluded_pre_term_closed_signals,
                                "excluded_post_term_signals": a.excluded_post_term_signals,
                                "excluded_unparseable_signals": a.excluded_unparseable_signals,
                            })),
                        });
                        (display, format!("{role} · {office}"), tid, rel)
                    }
                    "contractor" => {
                        let row = client
                            .query_opt(
                                "SELECT cnpj, legal_name, trade_name, entity_kind, source_name
                                 FROM contractors WHERE id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_contractor", e))?;
                        let Some(r) = row else {
                            return Err(StoreError::NotFound(format!(
                                "Contratada inexistente: {entity_id}"
                            )));
                        };
                        let cnpj: String = r.get(0);
                        let legal: String = r.get(1);
                        let trade: Option<String> = r.get(2);
                        let kind: String = r.get(3);
                        let src: String = r.get(4);
                        let contracts = pg_list_contracts_with_audit(
                            &client,
                            Some(entity_id),
                            None,
                            None,
                            false,
                        )
                        .await?;
                        let partners: Vec<Value> = client
                            .query(
                                "SELECT partner_name, role_description, reference_year::BIGINT, source_name
                                 FROM contractor_partners_qsa WHERE contractor_id = $1",
                                &[&entity_id],
                            )
                            .await
                            .map_err(|e| pg_err("rep_profile_contractor_qsa", e))?
                            .into_iter()
                            .map(|pr| {
                                json!({
                                    "partner_name": pr.get::<_, String>(0),
                                    "role_description": pr.get::<_, Option<String>>(1),
                                    "reference_year": pr.get::<_, Option<i64>>(2),
                                    "source_name": pr.get::<_, String>(3),
                                })
                            })
                            .collect();
                        let tid = contracts.first().map(|c| c.territory_id.clone());
                        let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                        let rel = json!({
                            "cnpj": cnpj,
                            "legal_name": legal,
                            "entity_kind": kind,
                            "contracts": contracts,
                            "capital_divergence_alert": has_div,
                            "qsa_partners": partners,
                            "source_name": src,
                        });
                        let sub = format!("CNPJ {cnpj} · {kind} · {legal}");
                        (trade.unwrap_or(legal), sub, tid, rel)
                    }
                    _ => unreachable!(),
                };

            let mandate_attr = if entity_type == "mandate" {
                pg_resolve_mandate_signals_and_attribution(&client, entity_id, &now_str).await?
            } else {
                None
            };
            let sids = if let Some(ref attr) = mandate_attr {
                attr.signal_ids.clone()
            } else {
                pg_signal_ids_for_entity(&client, entity_type, entity_id).await?
            };
            let auth_filter = match entity_type {
                "authority" => Some(entity_id),
                "mandate" => mandate_attr.as_ref().map(|a| a.authority_unit_id.as_str()),
                _ => None,
            };
            let mandate_win = mandate_attr.as_ref().map(|a| MetricTimeWindow {
                start_iso: &a.term_start,
                end_iso: &a.effective_window_end,
            });
            let metrics = pg_compute_metrics_for_signals_windowed(
                &client,
                &sids,
                &now_str,
                mq,
                true,
                auth_filter,
                mandate_win,
            )
            .await?;
            let load = pg_evaluate_structural_load(&client, territory_id.as_deref()).await?;
            let official_outcome_index = if matches!(entity_type, "territory" | "authority") {
                pg_evaluate_official_outcome_index(&client, territory_id.as_deref()).await?
            } else {
                None
            };

            if let Some(disp) =
                pg_compute_subunit_dispersion(&client, entity_type, entity_id, &now_str).await?
                && let Some(obj) = related.as_object_mut()
            {
                obj.insert(String::from("subunit_dispersion"), disp);
            }

            let mut recent_signals = Vec::new();
            if !sids.is_empty() {
                let srows = client
                    .query(
                        "SELECT s.id, s.protocol_code, s.summary, s.trust_tier, s.severity::BIGINT,
                                s.algedonic_score_x100, s.current_escalation_stage::BIGINT, s.created_at,
                                s.external_protocol_channel, s.external_protocol_code,
                                t.name AS territory_name,
                                COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc WHERE sc.signal_id = s.id), 0)::BIGINT AS adherents
                         FROM algedonic_signals s
                         LEFT JOIN territories t ON t.id = s.territory_id
                         WHERE s.id = ANY($1)
                         ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
                         LIMIT 20",
                        &[&sids],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_recent_signals", e))?;
                recent_signals = srows
                    .into_iter()
                    .map(|r| {
                        let score_x100: i64 = r.get(5);
                        json!({
                            "id": r.get::<_, String>(0),
                            "protocol_code": r.get::<_, String>(1),
                            "summary": r.get::<_, String>(2),
                            "trust_tier": r.get::<_, String>(3),
                            "severity": r.get::<_, i64>(4),
                            "algedonic_score": (score_x100 as f64) / 100.0,
                            "algedonic_score_x100": score_x100,
                            "current_escalation_stage": r.get::<_, i64>(6),
                            "created_at": r.get::<_, String>(7),
                            "external_protocol_channel": r.get::<_, Option<String>>(8),
                            "external_protocol_code": r.get::<_, Option<String>>(9),
                            "territory_name": r.get::<_, Option<String>>(10),
                            "adherents": r.get::<_, i64>(11),
                        })
                    })
                    .collect();
            }

            Ok(ReputationProfileOut {
                entity_type: String::from(entity_type),
                entity_id: String::from(entity_id),
                name,
                subtitle,
                territory_id,
                reputation: metrics.into(),
                structural_load: load,
                official_outcome_index,
                related,
                recent_signals,
            })
        })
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
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("register_official_channel_tx", e))?;

            let org_status: Option<String> = tx
                .query_opt(
                    "SELECT verification_status FROM community_orgs WHERE id = $1",
                    &[&input.community_org_id],
                )
                .await
                .map_err(|e| pg_err("reg_channel_org", e))?
                .map(|r| r.get(0));
            if org_status.as_deref() != Some("verified") {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Apenas organizações comunitárias verificadas podem registrar canais oficiais.",
                    ),
                });
            }

            let current_raw: String = tx
                .query_opt(
                    "SELECT official_channels_json FROM authority_units WHERE id = $1",
                    &[&input.authority_id],
                )
                .await
                .map_err(|e| pg_err("reg_channel_auth", e))?
                .map(|r| r.get(0))
                .ok_or_else(|| {
                    StoreError::NotFound(format!("Autoridade inexistente: {}", input.authority_id))
                })?;

            let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&current_raw)
                .unwrap_or_default();
            let now = utc_now_iso();
            map.insert(
                input.channel_type.clone(),
                Value::String(input.channel_value.clone()),
            );
            map.insert(String::from("dominio_validado"), Value::Bool(true));
            map.insert(
                String::from("verified_by_org"),
                Value::String(input.community_org_id.clone()),
            );
            map.insert(String::from("verified_at"), Value::String(now.clone()));
            let official_channels = Value::Object(map);
            let new_json = official_channels.to_string();

            tx.execute(
                "UPDATE authority_units SET official_channels_json = $1 WHERE id = $2",
                &[&new_json, &input.authority_id],
            )
            .await
            .map_err(|e| pg_err("reg_channel_update", e))?;

            let primary_terr: Option<String> = tx
                .query_opt(
                    "SELECT territory_id FROM authority_territories WHERE authority_unit_id = $1 LIMIT 1",
                    &[&input.authority_id],
                )
                .await
                .map_err(|e| pg_err("reg_channel_terr", e))?
                .map(|r| r.get(0));

            if let Some(ref tid) = primary_terr {
                pg_upsert_data_provenance(
                    &tx,
                    tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(2026),
                    1,
                    Some(&input.channel_value),
                    None,
                    &format!(
                        "Canal '{}' validado para {} por {}.",
                        input.channel_type, input.authority_id, input.community_org_id
                    ),
                    &now,
                )
                .await?;
            }

            let entry = pg_append_ledger_event(
                &tx,
                "official_channel_verified",
                &input.authority_id,
                &json!({
                    "authority_unit_id": input.authority_id,
                    "channel_type": input.channel_type,
                    "channel_value": input.channel_value,
                    "verified_by_org": input.community_org_id,
                    "justification": input.justification,
                }),
                Some(&now),
            )
            .await?;

            if let Some(ctx) = outbox_ctx {
                let _ = pg_emit_outbox_event(
                    &tx,
                    ctx,
                    "authority_official_channel_registered",
                    &input.authority_id,
                    &format!("{}:{}", input.authority_id, input.channel_type),
                    &json!({
                        "authority_unit_id": input.authority_id,
                        "channel_type": input.channel_type,
                        "channel_value": input.channel_value,
                        "community_org_id": input.community_org_id,
                        "verified_at": now,
                    }),
                    false,
                )
                .await;
            }

            tx.commit()
                .await
                .map_err(|e| pg_err("reg_channel_commit", e))?;

            Ok(RegisterOfficialChannelOut {
                authority_unit_id: input.authority_id.clone(),
                official_channels,
                ledger_seq: entry.seq,
                entry_hash: entry.entry_hash,
            })
        })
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
}
