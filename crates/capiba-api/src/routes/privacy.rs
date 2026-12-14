#![forbid(unsafe_code)]

//! Unified server-side privacy suppression (`< 5k` pop, `k < 5`, sub-municipal fail-closed,
//! and `embargo_status == 'embargoed_pending_guarantor'`) plus municipal-grain digital coercion
//! shadow detection (`anatel_sombra_digital_flag`, `mte_lista_suja_empregadores_total`).

use std::collections::{HashMap, HashSet};

use capiba_core::privacy::{MIN_SIGNAL_DISCLOSURE_K, MIN_SMALL_CELL_POP, requires_small_cell_suppression_for_level};
use capiba_store::algedonia_repo::{CorroborationCountsOut, SignalDetailOut, SignalSummaryOut};
use capiba_store::error::StoreResult;
use capiba_store::reputation_repo::SimilarSignalOut;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};

use crate::state::AppState;

/// Citizen Plain Language Layer message (Lei nº 15.263/2025) for public small-cell/embargo suppression.
pub const PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE: &str =
    "Relato protegido por sigilo local para evitar identificação de moradores — já encaminhado aos órgãos de proteção.";

pub const EMBARGO_PENDING_GUARANTOR: &str = "embargoed_pending_guarantor";
pub const EMBARGO_AUTO_ESCALATED_168H: &str = "auto_escalated_168h";

#[derive(Debug, Clone)]
pub(crate) struct TerritorySuppressionContext {
    pub level: Option<String>,
    pub municipal_ancestor_id: Option<String>,
    pub population_total: Option<i64>,
    pub k_eligible: i64,
    pub small_cell_suppressed: bool,
    pub anatel_shadow_flag: bool,
    pub mte_dirty_list_total: i64,
    pub mte_dirty_list_present: bool,
}

impl TerritorySuppressionContext {
    pub(crate) fn is_sub_municipal(&self) -> bool {
        matches!(
            self.level.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
            Some("census_tract" | "neighborhood" | "rpa_or_district" | "custom_zone")
        )
    }

    pub(crate) fn small_pop(&self) -> bool {
        self.population_total.is_some_and(|p| p < MIN_SMALL_CELL_POP)
    }

    /// Analytic coercion shadow signal at municipality grain (`#65` §1, `#68` §1.1):
    /// fires when `anatel_sombra_digital_flag > 0`, `mte_lista_suja_empregadores_total > 0`,
    /// or `small_pop && k_eligible < 5` — NEVER for an empty connected capital.
    pub(crate) fn digital_coercion_shadow_flag(&self, oi_mte_employers_n: Option<i64>) -> bool {
        let mte_flag = self.mte_dirty_list_present || oi_mte_employers_n.is_some_and(|n| n > 0);
        self.anatel_shadow_flag
            || mte_flag
            || (self.small_pop() && self.k_eligible < MIN_SIGNAL_DISCLOSURE_K)
    }
}

pub(crate) fn is_signal_embargoed(embargo_status: &str) -> bool {
    let norm = embargo_status.trim();
    norm.eq_ignore_ascii_case(EMBARGO_PENDING_GUARANTOR)
        || norm.eq_ignore_ascii_case(EMBARGO_AUTO_ESCALATED_168H)
}

pub(crate) fn should_redact_signal(ctx: &TerritorySuppressionContext, embargo_status: &str) -> bool {
    ctx.small_cell_suppressed || is_signal_embargoed(embargo_status)
}

pub(crate) fn truncate_created_at_to_month_window(raw: &str) -> String {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 7
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
    {
        return format!("{}-01T00:00:00Z", &trimmed[..7]);
    }
    String::from("1970-01-01T00:00:00Z")
}

fn load_territory_suppression_context_db(
    db: &CivicSqlDb,
    territory_id: &str,
) -> StoreResult<TerritorySuppressionContext> {
    let terr_row = db.query_opt(
        "SELECT level, parent_id FROM territories WHERE id = ?1",
        &[SqlParam::from(territory_id)],
    )?;
    let (level, initial_parent): (Option<String>, Option<String>) = match terr_row {
        Some(r) => (r.get_opt_string(0)?, r.get_opt_string(1)?),
        None => (None, None),
    };

    let is_sub_mun = matches!(
        level.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("census_tract" | "neighborhood" | "rpa_or_district" | "custom_zone")
    );

    let municipal_ancestor_id = if matches!(
        level.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("municipality")
    ) {
        Some(territory_id.to_owned())
    } else if is_sub_mun {
        let mut cursor = initial_parent.clone();
        let mut found_mun: Option<String> = None;
        for _ in 0..8 {
            let Some(cid) = cursor else { break };
            let anc = db.query_opt(
                "SELECT level, parent_id FROM territories WHERE id = ?1",
                &[SqlParam::from(cid.as_str())],
            )?;
            let Some(r) = anc else { break };
            let anc_lvl = r.get_opt_string(0)?;
            let anc_parent = r.get_opt_string(1)?;
            if anc_lvl.as_deref().is_some_and(|l| l.eq_ignore_ascii_case("municipality")) {
                found_mun = Some(cid);
                break;
            }
            cursor = anc_parent;
        }
        found_mun.or(initial_parent)
    } else {
        None
    };

    let pop_opt = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'populacao_total'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(territory_id)],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .map(|v| (v / 10_000).max(0));

    // Count ONLY eligible public non-embargoed signals across the territory subtree
    // (explicitly ignoring `logged`, `flagged_anomaly`, `retracted`, and `embargoed_pending_guarantor`).
    let k_eligible = db
        .query_opt(
            "WITH RECURSIVE sub(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, s.depth + 1
                FROM territories t
                JOIN sub s ON t.parent_id = s.id
                WHERE s.depth < 16
             )
             SELECT COUNT(*) FROM algedonic_signals a
             WHERE a.territory_id IN (SELECT id FROM sub)
               AND a.trust_tier NOT IN ('logged', 'carcara_collected', 'flagged_anomaly', 'retracted')
               AND COALESCE(a.embargo_status, 'none') NOT IN ('embargoed_pending_guarantor', 'auto_escalated_168h')",
            &[SqlParam::from(territory_id)],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0);

    let small_cell_suppressed = requires_small_cell_suppression_for_level(
        pop_opt,
        k_eligible,
        level.as_deref(),
    );

    let coercion_tid = municipal_ancestor_id.as_deref().unwrap_or(territory_id);
    let anatel_x10k = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'anatel_sombra_digital_flag'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(coercion_tid)],
        )?
        .and_then(|r| r.get_i64(0).ok());
    let mte_x10k = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'mte_lista_suja_empregadores_total'
             ORDER BY reference_year DESC LIMIT 1",
            &[SqlParam::from(coercion_tid)],
        )?
        .and_then(|r| r.get_i64(0).ok());

    Ok(TerritorySuppressionContext {
        level,
        municipal_ancestor_id,
        population_total: pop_opt,
        k_eligible,
        small_cell_suppressed,
        anatel_shadow_flag: anatel_x10k.is_some_and(|v| v > 0),
        mte_dirty_list_total: mte_x10k.map_or(0, |v| (v / 10_000).max(0)),
        mte_dirty_list_present: mte_x10k.is_some_and(|v| v > 0),
    })
}

pub(crate) async fn load_suppression_context(
    state: &AppState,
    territory_id: &str,
) -> StoreResult<TerritorySuppressionContext> {
    let db = state.civic_sql_db()?;
    let tid = territory_id.to_owned();
    tokio::task::spawn_blocking(move || load_territory_suppression_context_db(&db, &tid))
        .await
        .map_err(|e| {
            capiba_store::error::StoreError::BadRequest(format!(
                "Falha ao avaliar sigilo territorial: {e}"
            ))
        })?
}

pub(crate) async fn load_suppression_contexts_batch(
    state: &AppState,
    territory_ids: impl IntoIterator<Item = String>,
    signal_ids_for_embargo: impl IntoIterator<Item = String>,
) -> StoreResult<(HashMap<String, TerritorySuppressionContext>, HashSet<String>)> {
    let unique_tids: Vec<String> = territory_ids
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let unique_sids: Vec<String> = signal_ids_for_embargo
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if unique_tids.is_empty() && unique_sids.is_empty() {
        return Ok((HashMap::new(), HashSet::new()));
    }
    let db = state.civic_sql_db()?;
    tokio::task::spawn_blocking(move || {
        let mut contexts = HashMap::with_capacity(unique_tids.len());
        for tid in unique_tids {
            let ctx = load_territory_suppression_context_db(&db, &tid)?;
            contexts.insert(tid, ctx);
        }
        let mut embargoed_sids = HashSet::new();
        for sid in unique_sids {
            let is_emb = db
                .query_opt(
                    "SELECT COALESCE(embargo_status, 'none') FROM algedonic_signals WHERE id = ?1",
                    &[SqlParam::from(sid.as_str())],
                )?
                .and_then(|r| r.get_opt_string(0).ok().flatten())
                .is_some_and(|st| is_signal_embargoed(&st));
            if is_emb {
                embargoed_sids.insert(sid);
            }
        }
        Ok((contexts, embargoed_sids))
    })
    .await
    .map_err(|e| {
        capiba_store::error::StoreError::BadRequest(format!(
            "Falha ao avaliar sigilo territorial em lote: {e}"
        ))
    })?
}

pub(crate) fn redact_signal_summary(
    sig: &mut SignalSummaryOut,
    ctx: &TerritorySuppressionContext,
    force_redact: bool,
) -> bool {
    if !force_redact && !should_redact_signal(ctx, &sig.embargo_status) {
        return false;
    }
    sig.summary = String::from(PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE);
    sig.facility_id = None;
    sig.reporter_pep_declared = false;
    sig.pep_corroborations = 0;
    sig.pep_attestations = 0;
    sig.created_at = truncate_created_at_to_month_window(&sig.created_at);
    sig.updated_at = truncate_created_at_to_month_window(&sig.updated_at);
    sig.sla_due_at = sig
        .sla_due_at
        .as_deref()
        .map(truncate_created_at_to_month_window);
    if ctx.is_sub_municipal() {
        sig.territory_id = ctx
            .municipal_ancestor_id
            .clone()
            .unwrap_or_else(|| String::from("protected"));
        sig.territory_name = None;
    }
    true
}

pub(crate) fn redact_similar_signal(
    sig: &mut SimilarSignalOut,
    ctx: &TerritorySuppressionContext,
    embargoed: bool,
) -> bool {
    if !embargoed && !ctx.small_cell_suppressed {
        return false;
    }
    sig.summary = String::from(PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE);
    sig.facility_id = None;
    sig.facility_name = None;
    sig.created_at = truncate_created_at_to_month_window(&sig.created_at);
    if ctx.is_sub_municipal() {
        sig.territory_id = ctx
            .municipal_ancestor_id
            .clone()
            .unwrap_or_else(|| String::from("protected"));
        sig.territory_name = None;
    }
    true
}

pub(crate) fn redact_signal_detail(
    detail: &mut SignalDetailOut,
    ctx: &TerritorySuppressionContext,
) -> bool {
    if !redact_signal_summary(&mut detail.signal, ctx, false) {
        return false;
    }
    detail.signal.citizen_corroborations = 0;
    detail.signal.org_corroborations = 0;
    detail.signal.pep_corroborations = 0;
    detail.signal.pep_attestations = 0;
    detail.targets.clear();
    detail.events.clear();
    detail.corroborations = CorroborationCountsOut {
        citizens: 0,
        community_orgs: 0,
        total: 0,
        pep_citizens: 0,
    };
    detail.contest_quorum_count = 0;
    detail.confirm_quorum_count = 0;
    detail.pep_contest_attestations = 0;
    detail.pep_confirm_attestations = 0;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_signal_summary_clears_pep_fields_and_keeps_auto_escalated_168h_embargoed() {
        let ctx = TerritorySuppressionContext {
            level: Some(String::from("municipality")),
            municipal_ancestor_id: None,
            population_total: Some(12_000),
            k_eligible: 10,
            small_cell_suppressed: false,
            anatel_shadow_flag: false,
            mte_dirty_list_total: 0,
            mte_dirty_list_present: false,
        };
        assert!(is_signal_embargoed("embargoed_pending_guarantor"));
        assert!(is_signal_embargoed("auto_escalated_168h"));
        assert!(!is_signal_embargoed("guarantor_cleared"));

        let mut sig = SignalSummaryOut {
            id: String::from("sig-1"),
            protocol_code: String::from("CAP-2026-0001"),
            territory_id: String::from("br-pe-small"),
            territory_name: Some(String::from("Small Town")),
            facility_id: Some(String::from("fac-1")),
            policy_domain_code: String::from("saude"),
            demand_nature: String::from("service_or_infrastructure_gap"),
            federative_sphere: String::from("municipal"),
            primary_authority_unit_id: String::from("au-1"),
            primary_authority_name: Some(String::from("Prefeitura")),
            current_escalation_stage: 2,
            severity: 4,
            summary: String::from("Texto sensível de servidor público."),
            external_protocol_channel: None,
            external_protocol_code: None,
            location_verification_status: String::from("not_provided"),
            trust_tier: String::from("logged"),
            algedonic_score: 4.0,
            algedonic_score_x100: 400,
            citizen_corroborations: 1,
            org_corroborations: 0,
            reporter_pep_declared: true,
            carcara_collected: false,
            carcara_verbal_consent: false,
            pep_corroborations: 2,
            pep_attestations: 1,
            embargo_status: String::from("auto_escalated_168h"),
            protective_embargo_until: Some(String::from("2026-12-01T12:00:00Z")),
            target_subject_kind: String::from("public_service"),
            contract_id: None,
            contractor_id: None,
            contractor_cnpj: None,
            cnpj_root_8: None,
            concession_id: None,
            created_at: String::from("2026-12-01T15:30:00Z"),
            updated_at: String::from("2026-12-08T15:30:00Z"),
            sla_due_at: Some(String::from("2026-12-16T15:30:00Z")),
        };

        assert!(redact_signal_summary(&mut sig, &ctx, false));
        assert_eq!(sig.summary, PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE);
        assert!(sig.facility_id.is_none());
        assert!(!sig.reporter_pep_declared);
        assert_eq!(sig.pep_corroborations, 0);
        assert_eq!(sig.pep_attestations, 0);
        assert_eq!(sig.created_at, "2026-12-01T00:00:00Z");
    }
}
