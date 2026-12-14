//! Evidence bundle construction (Filter I paraconsistent `FdeState` + survival clocks +
//! vector/Gold/perimeter enrichment) over read-only `CivicOltpStore` queries.

use std::collections::{HashMap, HashSet};

use capiba_core::algedonia::{
    evaluate_vital_halt, is_vital_domain, vital_domain_severity4_tts_secs,
};
use capiba_core::harness::{
    Bounds, ControlTape, FdeState, Filter1Claim, GuardSite, HARNESS_SCALE, Instrument,
    LocalConsistency, Regime, Score, SealedState, Thresholds, step,
};
use capiba_core::policy_params::CapitalPolicyParams;
use capiba_lakehouse::diagnostics::GoldDiagnosticsReport;
use capiba_lakehouse::vector::{EvidenceProvenanceClass, VectorCollection};
use capiba_store::capital_repo::EquivocationCertificateOut;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::official_index::EpistemicBlindSpotOut;
use capiba_store::ports::{CivicOltpStore, SurvivalClockInputs};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::TerritoryIndicatorOut;
use chrono::{DateTime, Utc};

use super::verification::canonical_evidence_ref_id;
use super::{
    DEFAULT_ACCEPT_PPM, DEFAULT_BAND_WIDTH_PPM, DEFAULT_MAX_TOOLS, EvidenceBundle,
    EvidenceSourceRef, FdeSummary, RegionalHarnessScope, SurvivalClockAssessment,
};

const MAX_STRATIFIED_INDICATORS: usize = 10;

/// Selects up to 10 indicators using stratified socioeconomic/epistemic priority (`O(N)`) so
/// alphabetically early keys (e.g., `abastecimento_*`, `anatel_*`) never crowd out population,
/// income, mortality, IDEB, or sanitation in the LLM evidence bundle (`EVO-B16`).
pub(super) fn select_stratified_indicators(
    indicators: &[TerritoryIndicatorOut],
) -> Vec<&TerritoryIndicatorOut> {
    const STRATA: &[&[&str]] = &[
        &["populacao_total", "populacao_0_17"],
        &["renda_domiciliar_per_capita_brl", "adh_gini", "pib_per_capita_brl", "adh_idhm"],
        &["taxa_mortalidade_infantil", "cnes_equipes_esf", "cnes_leitos_sus", "cnes_carga_horaria_amb_h"],
        &["ideb_anos_iniciais", "ideb_anos_finais", "taxa_alfabetizacao_pct", "inep_matriculas_basica"],
        &["saneamento_adequado_pct"],
        &[
            "anatel_sombra_digital_flag",
            "emendas_cgu_transf_especial_empenhado_brl",
            "capag_rcl_brl",
            "populacao_quilombola",
            "populacao_indigena",
            "favelas_comunidades_urbanas_qtd",
        ],
    ];

    let mut latest_by_key: HashMap<&str, &TerritoryIndicatorOut> = HashMap::with_capacity(indicators.len());
    for ind in indicators {
        latest_by_key
            .entry(ind.metric_key.as_str())
            .and_modify(|cur| {
                if ind.reference_year > cur.reference_year {
                    *cur = ind;
                }
            })
            .or_insert(ind);
    }

    let mut selected: Vec<&TerritoryIndicatorOut> = Vec::with_capacity(MAX_STRATIFIED_INDICATORS);
    let mut seen: HashSet<&str> = HashSet::with_capacity(MAX_STRATIFIED_INDICATORS);

    // Pass 1: guarantee primary representative per stratum
    for keys in STRATA {
        for &k in *keys {
            if let Some(ind) = latest_by_key.get(k)
                && seen.insert(k)
            {
                selected.push(*ind);
                break;
            }
        }
    }

    // Pass 2: add secondary priority metrics within core strata until cap
    for keys in STRATA {
        for &k in *keys {
            if selected.len() >= MAX_STRATIFIED_INDICATORS {
                return selected;
            }
            if let Some(ind) = latest_by_key.get(k)
                && seen.insert(k)
            {
                selected.push(*ind);
            }
        }
    }

    // Pass 3: fill remaining slots with other indicators deterministically
    for ind in indicators {
        if selected.len() >= MAX_STRATIFIED_INDICATORS {
            break;
        }
        if seen.insert(ind.metric_key.as_str()) {
            selected.push(ind);
        }
    }

    selected
}

fn map_domain_for_vital_clock(domain_code: &str) -> &str {
    match domain_code.trim() {
        "infraestrutura_saneamento_habitacao" => "saneamento",
        "meio_ambiente_defesa_civil" => "defesa_civil",
        "infancia_juventude" => "eca",
        other => other,
    }
}

pub(super) fn evaluate_survival_clock_inputs(
    inputs: SurvivalClockInputs,
    now: DateTime<Utc>,
) -> SurvivalClockAssessment {
    const MAX_VALID_TTR_SECS: i64 = 365 * 86_400;
    const BACKLOG_ALERT_SECS: i64 = 30 * 86_400;

    // 1. TTR (temporal sanity `0 < ttr <= 365d`; `p90` for `n >= 5`; no synthetic 15d fallback!)
    let mut response_latencies: Vec<i64> = Vec::new();
    for (sig_at, resp_at) in inputs.response_latencies {
        if let (Ok(s_dt), Ok(r_dt)) = (
            DateTime::parse_from_rfc3339(&sig_at),
            DateTime::parse_from_rfc3339(&resp_at),
        ) {
            let secs = (r_dt - s_dt).num_seconds();
            if secs > 0 && secs <= MAX_VALID_TTR_SECS {
                response_latencies.push(secs);
            }
        }
    }
    response_latencies.sort_unstable();
    let ttr_sample_n = response_latencies.len();

    let (ttr_median_seconds, ttr_p90_seconds, ttr_from_latencies) = if ttr_sample_n > 0 {
        let med = response_latencies[ttr_sample_n / 2];
        if ttr_sample_n >= 5 {
            let idx = (9 * ttr_sample_n).div_ceil(10).saturating_sub(1).min(ttr_sample_n - 1);
            let p90 = response_latencies[idx];
            (Some(med), Some(p90), Some(p90))
        } else {
            // For n < 5 expose median as reference without triggering AlgedonicHalt on statistical tail (`DEC-016`)
            (Some(med), None, Some(med))
        }
    } else {
        (None, None, None)
    };

    let (ttr_seconds, ttr_source) = if let Some(v) = ttr_from_latencies {
        let src = if ttr_sample_n >= 5 {
            "empirical_p90"
        } else {
            "empirical_median_low_n"
        };
        (Some(v), String::from(src))
    } else {
        let mut sla_days_list = inputs.active_sla_days;
        if sla_days_list.is_empty() {
            (None, String::from("none"))
        } else {
            sla_days_list.sort_unstable();
            (
                Some(sla_days_list[sla_days_list.len() / 2].max(1) * 86_400),
                String::from("sla_nominal_fallback"),
            )
        }
    };

    let ttr_p90_mnar_saturated = inputs.total_responded_or_open_count > 0
        && inputs
            .contested_or_unanswered_count
            .saturating_mul(10)
            > inputs.total_responded_or_open_count;
    let censored_ratio_ppm = if inputs.total_responded_or_open_count > 0 {
        let num = u128::from(inputs.contested_or_unanswered_count) * 1_000_000;
        let ratio = (num / u128::from(inputs.total_responded_or_open_count)).min(1_000_000);
        Some(i64::try_from(ratio).unwrap_or(1_000_000))
    } else {
        None
    };

    // Open corroborated signals backlog (`DEC-019` — dedicated alert without blind AlgedonicHalt)
    let mut corroborated_backlog_max_secs: Option<i64> = None;
    for created_str in inputs.corroborated_open_created_at {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&created_str) {
            let age = (now - dt.with_timezone(&Utc)).num_seconds().max(0);
            corroborated_backlog_max_secs = Some(match corroborated_backlog_max_secs {
                Some(cur) if cur >= age => cur,
                _ => age,
            });
        }
    }
    let backlog_age_alert = corroborated_backlog_max_secs.is_some_and(|age| age > BACKLOG_ALERT_SECS);
    let ttr_censored_underestimate_warning =
        censored_ratio_ppm.is_some_and(|r| r >= 500_000) && backlog_age_alert;

    // 2. TTS (critical survival window of open signals)
    let mut worst_tts: Option<(i64, i64, String)> = None;
    for (sev, domain_code, sla_due_at) in inputs.open_signals {
        let mapped = map_domain_for_vital_clock(&domain_code);
        let mut sig_tts = if is_vital_domain(mapped) {
            match sev {
                5.. => 3_600,
                4 => vital_domain_severity4_tts_secs(mapped),
                3 => 7 * 86_400,
                _ => 30 * 86_400,
            }
        } else {
            match sev {
                5.. => 3 * 86_400,
                4 => 7 * 86_400,
                _ => 30 * 86_400,
            }
        };
        if let Some(sla_str) = sla_due_at
            && let Ok(sla_dt) = DateTime::parse_from_rfc3339(&sla_str)
        {
            let remaining = (sla_dt.with_timezone(&Utc) - now).num_seconds();
            if remaining < 0 {
                // `DEC-019`: routine SLA delay (sev < 4) goes to backlog/escalation, never collapses to lethal TTS=0.
                if sev >= 4 {
                    sig_tts = 0;
                }
            } else {
                sig_tts = sig_tts.min(remaining);
            }
        }

        let replace = match &worst_tts {
            None => true,
            Some((cur_tts, cur_sev, _)) => {
                sig_tts < *cur_tts || (sig_tts == *cur_tts && sev > *cur_sev)
            }
        };
        if replace {
            worst_tts = Some((sig_tts, sev, mapped.to_owned()));
        }
    }

    let (tts_seconds, max_sev, worst_domain) = worst_tts
        .unwrap_or_else(|| (ttr_seconds.unwrap_or(30 * 86_400).max(30 * 86_400), 1, String::from("geral")));

    let allow_tail_halt = ttr_from_latencies.is_none() || ttr_sample_n >= 5;
    let emergency_physical =
        is_vital_domain(&worst_domain) && (max_sev >= 5 || (max_sev >= 4 && tts_seconds == 0));
    let halt_triggered = if let Some(ttr) = ttr_seconds {
        let vital_eval = evaluate_vital_halt(tts_seconds, ttr, max_sev, &worst_domain);
        if allow_tail_halt {
            vital_eval.halt_triggered
        } else {
            emergency_physical
        }
    } else {
        emergency_physical
    };

    SurvivalClockAssessment {
        tts_seconds,
        ttr_seconds,
        ttr_p90_seconds,
        ttr_median_seconds,
        ttr_sample_n,
        censored_ratio_ppm,
        corroborated_backlog_max_secs,
        backlog_age_alert,
        ttr_source,
        ttr_censored_underestimate_warning,
        ttr_p90_mnar_saturated,
        halt_triggered,
    }
}

async fn compute_territory_survival_clocks(
    store: &dyn CivicOltpStore,
    territory_id: Option<&str>,
) -> SurvivalClockAssessment {
    let scope_tid = territory_id.map(str::trim).filter(|s| !s.is_empty());

    let now = Utc::now();
    let inputs = store
        .get_survival_clock_inputs(scope_tid)
        .await
        .unwrap_or_default();
    evaluate_survival_clock_inputs(inputs, now)
}

pub(super) fn ppm_to_pct(ppm: i64) -> f64 {
    ((ppm as f64) / 10_000.0 * 10.0).round() / 10.0
}

/// Builds the read-only evidence bundle via the OLTP port (`CivicOltpStore`),
/// applying the paraconsistent Filter I (`FdeState`) and the `step` operator.
pub async fn build_territory_evidence_bundle(
    store: &dyn CivicOltpStore,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
    city_name: Option<&str>,
    uf: Option<&str>,
) -> StoreResult<EvidenceBundle> {
    build_territory_evidence_bundle_with_params(
        store,
        territory_id,
        municipality_id,
        city_name,
        uf,
        &CapitalPolicyParams::default(),
    )
    .await
}

/// Versioned-policy variant of [`build_territory_evidence_bundle`].
pub async fn build_territory_evidence_bundle_with_params(
    store: &dyn CivicOltpStore,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
    city_name: Option<&str>,
    uf: Option<&str>,
    capital_params: &CapitalPolicyParams,
) -> StoreResult<EvidenceBundle> {
    let resolved_id = store
        .resolve_territory_by_name(territory_id, municipality_id, city_name, uf)
        .await?;

    let mut context_lines = Vec::new();
    let mut valid_ref_ids = HashSet::new();
    let mut sources_consulted = Vec::new();
    let mut fde_summary = FdeSummary {
        true_count: 0,
        false_count: 0,
        neither_gaps: 0,
        both_conflicts: 0,
    };
    let mut fde_conflicts = Vec::new();
    let mut archive_gaps = Vec::new();
    let mut evidence_hashes = Vec::new();
    let mut tools_used: u8 = 0;

    let mut t3_score: Option<i64> = None;
    let mut t5_score: Option<i64> = None;
    let mut t6_score: Option<i64> = None;
    let mut prov_coverage_ppm: Option<i64> = None;
    let mut prov_entity_omissions: usize = 0;
    let mut incomplete_site: Option<GuardSite> = None;
    let mut gov_channel_ok = true;
    let mut epistemic_blind_spot: Option<EpistemicBlindSpotOut> = None;
    let mut equivocation_certificates: Vec<EquivocationCertificateOut> = Vec::new();
    let mut territory_label = city_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Brasil (visão geral)")
        .to_owned();

    if let Some(ref tid) = resolved_id {
        // 1. Territorial dossier (IBGE Census, facilities, authorities, signals)
        if let Ok(dossier) = store.get_territory_dossier(tid).await {
            tools_used = tools_used.saturating_add(1);
            territory_label = dossier.territory.name.clone();
            let ref_id = format!("DOSSIER:{}", dossier.territory.id);
            valid_ref_ids.insert(ref_id.clone());
            sources_consulted.push(EvidenceSourceRef {
                ref_id: ref_id.clone(),
                label: format!("Dossiê Territorial ({})", dossier.territory.name),
                fde: String::from(FdeState::True.as_str()),
                sha256: None,
            });
            fde_summary.true_count += 1;

            let total_indicators = dossier.indicators.len();
            let chosen = select_stratified_indicators(&dossier.indicators);
            let has_fallback_indicator = chosen.iter().any(|i| i.municipal_fallback);
            let ind_summary: Vec<String> = chosen
                .into_iter()
                .map(|ind| {
                    let scale_tag = if ind.municipal_fallback {
                        " [escala=municipal/municipal_fallback]"
                    } else {
                        ""
                    };
                    format!(
                        "{}={} {} ({} {}){scale_tag}",
                        ind.metric_key, ind.metric_value, ind.unit, ind.source_name, ind.reference_year
                    )
                })
                .collect();
            context_lines.push(format!(
                "[{ref_id}] Território={} (nível={}, IBGE={}): equipamentos={}, autoridades={}, sinais={}, indicadores(seleção estratificada {} de {})=[{}]",
                dossier.territory.name,
                dossier.territory.level,
                dossier.territory.ibge_code.as_deref().unwrap_or("—"),
                dossier.facilities.len(),
                dossier.authorities.len(),
                dossier.signals.len(),
                ind_summary.len(),
                total_indicators,
                ind_summary.join("; ")
            ));
            if dossier.data_resolution_note.is_some() || has_fallback_indicator {
                let note = dossier.data_resolution_note.as_deref().unwrap_or(
                    "Indicadores herdados da escala municipal (não atribuir diretamente ao bairro).",
                );
                archive_gaps.push(format!(
                    "Ressalva municipal_fallback / escala ecológica ({}): {note}",
                    dossier.territory.level
                ));
                context_lines.push(format!(
                    "[GUARDRAIL:municipal_fallback] Escala de dados ({}): {note}",
                    dossier.territory.level
                ));
            }
            if dossier
                .indicators
                .iter()
                .any(|i| i.metric_key == "anatel_sombra_digital_flag" && i.metric_value > 0.0)
            {
                archive_gaps.push(String::from(
                    "Sinal analítico de sombra digital (ANATEL): baixa cobertura móvel pode restringir relatos locais.",
                ));
                context_lines.push(String::from(
                    "[GUARDRAIL:digital_coercion_shadow] anatel_sombra_digital_flag > 0",
                ));
            }
            if dossier
                .indicators
                .iter()
                .any(|i| i.metric_key == "mte_lista_suja_empregadores_total" && i.metric_value > 0.0)
            {
                archive_gaps.push(String::from(
                    "Registro oficial MTE (Lista Suja de trabalho análogo ao escravo > 0): prioridade de fiscalização S3*.",
                ));
                context_lines.push(String::from(
                    "[GUARDRAIL:digital_coercion_shadow] mte_lista_suja_empregadores_total > 0",
                ));
            }

            if !dossier.signals.is_empty() {
                for sig in dossier.signals.iter().take(5) {
                    let sref = format!("SIG:{}", sig.protocol_code);
                    valid_ref_ids.insert(sref.clone());
                    let is_corroborated = !matches!(
                        sig.trust_tier.as_str(),
                        "logged"
                            | "carcara_collected"
                            | "flagged_anomaly"
                            | "mediated_institutional"
                            | "retracted"
                    ) && (sig.citizen_corroborations > 0 || sig.org_corroborations > 0);
                    let sig_fde = if is_corroborated {
                        fde_summary.true_count += 1;
                        FdeState::True
                    } else {
                        fde_summary.neither_gaps += 1;
                        FdeState::Neither
                    };
                    sources_consulted.push(EvidenceSourceRef {
                        ref_id: sref.clone(),
                        label: format!("Sinal comunitário {}", sig.protocol_code),
                        fde: String::from(sig_fde.as_str()),
                        sha256: None,
                    });
                    context_lines.push(format!(
                        "[{sref}] tier={}, fde={}, estágio={}, corroborações={}c/{}osc: {}",
                        sig.trust_tier,
                        sig_fde.as_str(),
                        sig.current_escalation_stage,
                        sig.citizen_corroborations,
                        sig.org_corroborations,
                        sig.summary
                    ));
                }
            }
        }

        // 2. 6-axis official provenance (Filter I: True / False / Neither)
        if let Ok(prov) = store.get_provenance(tid).await {
            tools_used = tools_used.saturating_add(1);
            if prov.total_sources > 0
                && prov.ingested_sources == 0
                && prov.pending_connectors > 0
            {
                incomplete_site = Some(GuardSite::T3ArchiveOmission);
            }
            prov_entity_omissions = prov.entity_omissions_verified;
            if prov.entity_omissions_verified > 0 {
                gov_channel_ok = false;
            }
            let truncated_audited = prov
                .sources
                .iter()
                .filter(|src| {
                    src.is_truncated && matches!(src.status.as_str(), "ingested" | "measured_zero")
                })
                .count();
            let audited_ok_total = prov
                .ingested_sources
                .saturating_add(prov.measured_zero_sources)
                .saturating_add(prov.inapplicable_sources);
            let audited_ok = audited_ok_total.saturating_sub(truncated_audited);
            let prov_denom = audited_ok.saturating_add(prov.entity_omissions_verified);
            if prov_denom >= 3
                && let (Ok(num), Ok(den)) = (i128::try_from(audited_ok), i128::try_from(prov_denom))
            {
                prov_coverage_ppm = i64::try_from((num * i128::from(HARNESS_SCALE)) / den)
                    .ok()
                    .map(|v| v.clamp(0, HARNESS_SCALE));
            }

            for src in &prov.sources {
                let pref = format!("PROV:{}", src.source_code);
                let fde = match src.status.as_str() {
                    "ingested" | "measured_zero" => {
                        fde_summary.true_count += 1;
                        FdeState::True
                    }
                    "entity_omission_verified" => {
                        fde_summary.false_count += 1;
                        fde_conflicts.push(format!(
                            "Omissão oficial verificada em {} ({})",
                            src.source_label, src.detail
                        ));
                        FdeState::False
                    }
                    "inapplicable" => FdeState::Neither,
                    _ => {
                        fde_summary.neither_gaps += 1;
                        archive_gaps.push(format!(
                            "{} ({}): {}",
                            src.source_label, src.status, src.detail
                        ));
                        FdeState::Neither
                    }
                };
                if let Some(ref h) = src.payload_sha256 {
                    evidence_hashes.push(h.clone());
                }
                valid_ref_ids.insert(pref.clone());
                sources_consulted.push(EvidenceSourceRef {
                    ref_id: pref.clone(),
                    label: src.source_label.clone(),
                    fde: String::from(fde.as_str()),
                    sha256: src.payload_sha256.clone(),
                });
                context_lines.push(format!(
                    "[{pref}] fonte={}, status={}, fde={}, registros={}, detalhe={}",
                    src.source_label, src.status, fde.as_str(), src.records_count, src.detail
                ));
            }
        }

        // 3. PNCP contracts & paraconsistent conflict (Paid vs Field -> FdeState::Both)
        if let Ok(contracts) = store
            .list_contracts_with_audit_scoped(None, None, None, Some(tid), false)
            .await
        {
            tools_used = tools_used.saturating_add(1);
            let mut ordered_contracts = contracts.clone();
            ordered_contracts.sort_by_key(|c| !c.capital_divergence_alert);
            let shown_contracts: Vec<_> = ordered_contracts.iter().take(6).collect();
            if !contracts.is_empty() {
                context_lines.push(format!(
                    "[CONTRACT_SUMMARY] Contratos PNCP exibindo {} de {} (priorizados por divergência)",
                    shown_contracts.len(),
                    contracts.len()
                ));
            }
            for c in shown_contracts {
                let cref = format!("CONTRACT:{}", c.contract_number);
                let pncp_paid_unknown =
                    c.paid_ratio_ppm <= 0 && c.source_name.to_ascii_lowercase().contains("pncp");
                let paid_ppm =
                    (!pncp_paid_unknown).then_some(c.paid_ratio_ppm.clamp(0, HARNESS_SCALE));
                let merged = if c.capital_divergence_alert {
                    if pncp_paid_unknown
                        && c.field_audit_irregularities == 0
                        && c.amendment_ratio_ppm < capital_params.high_amendment_ratio_ppm
                    {
                        Filter1Claim::new(FdeState::False, LocalConsistency::Consistent, None)
                    } else {
                        let paper_claim =
                            Filter1Claim::new(FdeState::True, LocalConsistency::Consistent, paid_ppm);
                        let field_claim =
                            Filter1Claim::new(FdeState::False, LocalConsistency::Consistent, None);
                        paper_claim.merge_claim(field_claim)
                    }
                } else if c.observability_status == "verified_regular_s3star"
                    || (c.field_audits_count > 0 && c.field_audit_irregularities == 0)
                {
                    Filter1Claim::new(FdeState::True, LocalConsistency::Consistent, paid_ppm)
                } else {
                    Filter1Claim::new(FdeState::Neither, LocalConsistency::Consistent, None)
                };

                match merged.fde {
                    FdeState::Both => {
                        fde_summary.both_conflicts += 1;
                        fde_conflicts.push(format!(
                            "Conflito pago x campo no contrato {} ({}): {}",
                            c.contract_number,
                            c.contractor_name,
                            c.divergence_reasons.join("; ")
                        ));
                    }
                    FdeState::True => {
                        fde_summary.true_count += 1;
                    }
                    FdeState::False => {
                        fde_summary.false_count += 1;
                        if c.capital_divergence_alert && !c.divergence_reasons.is_empty() {
                            fde_conflicts.push(format!(
                                "Divergência sob desembolso omitido no contrato {} ({}): {}",
                                c.contract_number,
                                c.contractor_name,
                                c.divergence_reasons.join("; ")
                            ));
                        }
                    }
                    FdeState::Neither => {
                        fde_summary.neither_gaps += 1;
                    }
                }

                valid_ref_ids.insert(cref.clone());
                sources_consulted.push(EvidenceSourceRef {
                    ref_id: cref.clone(),
                    label: format!("Contrato {} ({})", c.contract_number, c.contractor_name),
                    fde: String::from(merged.fde.as_str()),
                    sha256: None,
                });
                let paid_desc = if pncp_paid_unknown {
                    String::from("nao_informado")
                } else {
                    format!("{:.1}%", c.paid_pct)
                };
                context_lines.push(format!(
                    "[{cref}] contratada={}, total_brl={:.2}, pago_pct={}, fde={}, divergência={}, obs={}",
                    c.contractor_name,
                    c.total_value_brl,
                    paid_desc,
                    merged.fde.as_str(),
                    c.capital_divergence_alert,
                    c.observability_label
                ));
            }
        }

        // 4-6. Independent territory evidence queries in parallel
        let (silent_res, qsa_res, reps_res) = tokio::join!(
            store.get_silent_high_value_audit_queue_scoped(None, Some(tid), 5),
            store.evaluate_qsa_risk_alerts(Some(tid)),
            store.list_reputation_rankings("territory", None, Some(tid), 10, None, None),
        );

        // 4. Proactive System 3* queue (high-value silence)
        if let Ok(silent) = silent_res
            && !silent.is_empty()
        {
            tools_used = tools_used.saturating_add(1);
            let sref = String::from("S3STAR:queue");
            valid_ref_ids.insert(sref.clone());
            sources_consulted.push(EvidenceSourceRef {
                ref_id: sref.clone(),
                label: format!("Fila proativa Sistema 3* ({} contrato(s) em silêncio)", silent.len()),
                fde: String::from(FdeState::Neither.as_str()),
                sha256: None,
            });
            fde_summary.neither_gaps += 1;
            let sample: Vec<String> = silent
                .iter()
                .take(3)
                .map(|c| format!("{} (R$ {:.2})", c.contract_number, c.total_value_brl))
                .collect();
            archive_gaps.push(format!(
                "{} contrato(s) de alto valor sem vistorias/relatos comunitários (Sistema 3*): {}",
                silent.len(),
                sample.join(", ")
            ));
            context_lines.push(format!(
                "[{sref}] {} contrato(s) de alto valor em silêncio comunitário: {}",
                silent.len(),
                sample.join(", ")
            ));
        }

        // 5. QSA risk alerts (Receita Federal)
        if let Ok(qsa_alerts) = qsa_res
            && !qsa_alerts.is_empty()
        {
            tools_used = tools_used.saturating_add(1);
            let qref = String::from("QSA:alerts");
            valid_ref_ids.insert(qref.clone());
            sources_consulted.push(EvidenceSourceRef {
                ref_id: qref.clone(),
                label: format!("Alertas QSA Receita Federal ({})", qsa_alerts.len()),
                fde: String::from(FdeState::Both.as_str()),
                sha256: None,
            });
            fde_summary.both_conflicts += 1;
            for a in qsa_alerts.iter().take(3) {
                fde_conflicts.push(format!("Alerta QSA ({}): {}", a.alert_kind, a.detail));
            }
            context_lines.push(format!(
                "[{qref}] {} alerta(s) societário(s) QSA detectado(s).",
                qsa_alerts.len()
            ));
        }

        // 6. Territory 4D Anti-Shadow Reputation
        let mut resolved_oi = None;
        if let Ok(reps) = reps_res
            && let Some(item) = reps.iter().find(|r| r.entity_id == *tid).or_else(|| reps.first())
        {
            tools_used = tools_used.saturating_add(1);
            let rref = format!("REP:{}", item.entity_id);
            valid_ref_ids.insert(rref.clone());
            sources_consulted.push(EvidenceSourceRef {
                ref_id: rref.clone(),
                label: format!("Reputação 4D ({})", item.name),
                fde: String::from(FdeState::True.as_str()),
                sha256: None,
            });
            fde_summary.true_count += 1;
            if let Some(ref oi) = item.official_outcome_index {
                if item.entity_id == *tid {
                    resolved_oi = Some(oi.clone());
                }
                t3_score = oi.s_epi_ppm.or(prov_coverage_ppm);
                t5_score = oi.s_vital_ppm;
                t6_score = oi.s_gov_ppm;
                context_lines.push(format!(
                    "[{rref}] reputação={}, piso_leontief={:?}%, zona_sombra={}, queda_rápida={}, resultado_oficial={:?}% ({}), vital={:?}%, epi={:?}%, gov={:?}%, eixos_violados_indep={:?}, olc_calibrado={}, eixo_inconclusivo={}, penumbra={:?}",
                    item.reputation.verdict_label,
                    item.reputation.leontief_floor_pct,
                    item.reputation.shadow_masking_risk,
                    item.reputation.rapid_degradation_alert,
                    oi.final_score_pct,
                    oi.verdict_label,
                    oi.s_vital_pct,
                    oi.s_epi_pct,
                    oi.s_gov_pct,
                    oi.independently_breached_axes,
                    oi.olc_calibrated,
                    oi.binding_axis_inconclusive,
                    oi.threshold_penumbra_axes,
                ));
            }
        }

        // 7. Epistemic Blind Spot (Meng / Chao2) & official measurement fallback if rep list is empty
        let oi_opt = if resolved_oi.is_some() {
            resolved_oi
        } else {
            store.evaluate_official_outcome_index(Some(tid)).await.ok().flatten()
        };
        if let Some(oi) = oi_opt {
            if t3_score.is_none() {
                t3_score = oi.s_epi_ppm.or(prov_coverage_ppm);
            }
            if t5_score.is_none() {
                t5_score = oi.s_vital_ppm;
            }
            if t6_score.is_none() {
                t6_score = oi.s_gov_ppm;
            }
            if !context_lines.iter().any(|l| l.contains("olc_calibrado=")) {
                context_lines.push(format!(
                    "[OI:{tid}] resultado_oficial={:?}% ({}), vital={:?}%, epi={:?}%, gov={:?}%, eixos_violados_indep={:?}, olc_calibrado={}, eixo_inconclusivo={}, penumbra={:?}",
                    oi.final_score_pct,
                    oi.verdict_label,
                    oi.s_vital_pct,
                    oi.s_epi_pct,
                    oi.s_gov_pct,
                    oi.independently_breached_axes,
                    oi.olc_calibrated,
                    oi.binding_axis_inconclusive,
                    oi.threshold_penumbra_axes,
                ));
            }
            if !oi.indicators.low_stability_flags.is_empty() {
                let flags = oi.indicators.low_stability_flags.join(", ");
                archive_gaps.push(format!(
                    "Ressalva estatística de pequeno-N ({flags}): taxas brutas possuem alta variância amostral."
                ));
                context_lines.push(format!("[GUARDRAIL:low_stability] {flags}"));
            }
            if !oi.truncated_sources.is_empty() {
                let trunc = oi.truncated_sources.join(", ");
                archive_gaps.push(format!(
                    "Amostra parcial oficial (is_truncated = 1) nas fontes: {trunc}."
                ));
                context_lines.push(format!("[GUARDRAIL:is_truncated] fontes={trunc}"));
            }
            if let Some(bs) = oi.epistemic_blind_spot {
                if bs.warning {
                    let bref = format!("BLINDSPOT:{tid}");
                    valid_ref_ids.insert(bref.clone());
                    sources_consulted.push(EvidenceSourceRef {
                        ref_id: bref.clone(),
                        label: bs.label.clone(),
                        fde: String::from(FdeState::Neither.as_str()),
                        sha256: None,
                    });
                    fde_summary.neither_gaps += 1;
                    archive_gaps.push(bs.detail.clone());
                    context_lines.push(format!("[{bref}] {}", bs.detail));
                }
                epistemic_blind_spot = Some(bs);
            }
        }

        // 8. Equivocation Certificates (CRDT)
        if let Ok(certs) = store
            .list_equivocation_certificates(None, None, Some(tid))
            .await
            && !certs.is_empty()
        {
            tools_used = tools_used.saturating_add(1);
            let eref = format!("EQUIV:{tid}");
            valid_ref_ids.insert(eref.clone());
            sources_consulted.push(EvidenceSourceRef {
                ref_id: eref.clone(),
                label: format!("Certificados de Equivocação ({})", certs.len()),
                fde: String::from(FdeState::Both.as_str()),
                sha256: certs.first().map(|c| c.payload_sha256.clone()),
            });
            fde_summary.both_conflicts += certs.len();
            t6_score = Some(0);
            for cert in certs.iter().take(4) {
                fde_conflicts.push(format!(
                    "Equivocação registrada ({}:{}) {} vs {}",
                    cert.entity_type, cert.entity_id, cert.claim_a_ref, cert.claim_b_ref
                ));
            }
            context_lines.push(format!(
                "[{eref}] {} certificado(s) criptográfico(s) de equivocação detectado(s).",
                certs.len()
            ));
            equivocation_certificates = certs;
        }
    } else {
        incomplete_site = Some(GuardSite::T1Framing);
        archive_gaps.push(String::from(
            "Nenhum município ativo específico vinculado à pergunta; resposta baseada apenas no marco metodológico.",
        ));
        context_lines.push(String::from(
            "[SYS:capiba-methodology] Nenhum território municipal específico selecionado. Responda sobre a arquitetura do Capiba (Piso de Leontief, Matriz 3D, Sistema 3*, Zero Dado Sintético).",
        ));
        valid_ref_ids.insert(String::from("SYS:capiba-methodology"));
    }

    if tools_used == 0 {
        tools_used = 1;
    }

    if let Some(bs) = epistemic_blind_spot.as_ref()
        && bs.meng_abs_bias_ppm.is_none()
    {
        if bs.signals_count == 0 {
            archive_gaps.push(String::from(
                "Viés de Meng não estimável (0 sinais cívicos observados; intervalo sem alargamento sintético).",
            ));
        } else {
            archive_gaps.push(format!(
                "Há {} sinal(is) cívico(s) observado(s), mas o viés de Meng não é estimável sem estimador empírico de correlação de não-resposta (ρ_R,Y).",
                bs.signals_count
            ));
        }
    }

    let survival_clock = compute_territory_survival_clocks(store, resolved_id.as_deref()).await;
    if survival_clock.ttr_p90_mnar_saturated {
        let mnar_msg = format!(
            "P90 de TTR saturado sob MNAR (>10% de sinais contestados ou sem resposta; censurados={:?} ppm).",
            survival_clock.censored_ratio_ppm
        );
        archive_gaps.push(mnar_msg.clone());
        context_lines.push(format!("[SURVIVAL_CLOCK:mnar] {mnar_msg}"));
    }
    let tts_seconds = survival_clock.tts_seconds;
    let ttr_seconds = survival_clock.ttr_seconds;
    let vital_halt_triggered = survival_clock.halt_triggered;
    if vital_halt_triggered {
        t5_score = Some(0);
    }
    if prov_entity_omissions > 0 {
        t6_score = Some(0);
    }

    // `T1`, `T2`, `T4`, and `T7` stay `Score::Missing` (never fabricated with constants);
    // only `T3`, `T5`, and `T6` receive real measurements when available.
    let site_opts = [None, None, t3_score, None, t5_score, t6_score, None];
    let site_scores = site_opts.map(|opt| opt.map_or(Score::Missing, Score::Present));
    let instrument = Instrument::Incomplete(incomplete_site.unwrap_or(GuardSite::T1Framing));

    let mut bundle = EvidenceBundle {
        territory_id: resolved_id,
        territory_label,
        regional_scope: None,
        context_lines,
        valid_ref_ids,
        sources_consulted,
        fde_summary,
        fde_conflicts,
        archive_gaps,
        site_scores,
        instrument,
        bounds: Bounds {
            lower_ppm: 0,
            upper_ppm: 0,
            capacity_ppm: DEFAULT_ACCEPT_PPM,
        },
        gov_channel_ok,
        tools_used,
        max_tools: DEFAULT_MAX_TOOLS,
        evidence_hashes,
        tts_seconds,
        ttr_seconds,
        vital_halt_triggered,
        survival_clock,
        epistemic_blind_spot,
        equivocation_certificates,
        seal_error: None,
        regime: Regime::Quarantine(GuardSite::T1Framing),
    };
    seal_evidence_bundle(&mut bundle, true);
    Ok(bundle)
}

pub fn stamp_provisional_rollup_provenance(
    bundle: &mut EvidenceBundle,
    local_manifest_sha256: &str,
    synced_frost_manifest_sha256: Option<&str>,
) {
    let frost_part = synced_frost_manifest_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    let tag = format!(
        "prov:1|local:{}|frost:{}",
        local_manifest_sha256.trim(),
        frost_part
    );
    if !bundle.evidence_hashes.iter().any(|h| h == &tag) {
        bundle.evidence_hashes.push(tag);
    }
}

fn query_explicitly_targets_regional_scale(
    db: &CivicSqlDb,
    prompt: &str,
    explicit_territory_id: Option<&str>,
    explicit_territory_name: Option<&str>,
) -> bool {
    if let Some(req_tid) = explicit_territory_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let req_lvl = db
            .query_opt(
                "SELECT level FROM territories WHERE id = ?1",
                &[SqlParam::from(req_tid)],
            )
            .ok()
            .flatten()
            .and_then(|r| r.get_opt_string(0).ok().flatten())
            .map(|s| s.to_ascii_lowercase());
        if matches!(
            req_lvl.as_deref(),
            Some("immediate_region" | "intermediate_region" | "state" | "macroregion" | "country")
        ) {
            return true;
        }
    }
    let combined = format!(
        "{} {}",
        prompt.to_ascii_lowercase(),
        explicit_territory_name
            .unwrap_or("")
            .to_ascii_lowercase()
    );
    const REGIONAL_TERMS: &[&str] = &[
        "rgi",
        "rgint",
        "região imediata",
        "regiao imediata",
        "região intermediária",
        "regiao intermediaria",
        "macrorregião",
        "macrorregiao",
        "ibge_macro_5",
        "ibge_2017",
        "comparar com uf",
        "comparar com o estado",
        "escala regional",
        "nível estadual",
        "nivel estadual",
    ];
    REGIONAL_TERMS.iter().any(|kw| combined.contains(kw))
}

/// Strict `prov:1` inheritance rule (`#68` §1.2):
/// - Pure municipal queries NEVER inherit `prov:1` from transversal meshes (`sus_cir`, `munic_consortia`)
///   or unrequested regional rollups;
/// - Stamps `prov:1` ONLY when nuclear municipal sources (`territory_indicators`, `budget_execution_loa`,
///   `territory_data_provenance`) are provisional, OR when the query explicitly involves
///   `RGI/RGInt/UF/Macro` with a provisional snapshot in `territory_rollup_snapshots`
///   (excluding transversal meshes `sus_cir` and `munic_consortia`).
pub fn resolve_provisional_rollup_provenance_db(
    db: &CivicSqlDb,
    territory_id: &str,
    prompt: &str,
    explicit_territory_id: Option<&str>,
    explicit_territory_name: Option<&str>,
) -> Option<(String, Option<String>)> {
    let terr_row = db
        .query_opt(
            "SELECT level, parent_id FROM territories WHERE id = ?1",
            &[SqlParam::from(territory_id)],
        )
        .ok()
        .flatten();
    let (level_opt, mut cursor_parent) = match terr_row {
        Some(r) => (
            r.get_opt_string(0).ok().flatten().map(|s| s.to_ascii_lowercase()),
            r.get_opt_string(1).ok().flatten(),
        ),
        None => (None, None),
    };

    let is_regional = matches!(
        level_opt.as_deref(),
        Some("immediate_region" | "intermediate_region" | "state" | "macroregion" | "country")
    );
    if is_regional {
        if let Ok(Some(row)) = db.query_opt(
            "SELECT local_membership_manifest_sha256, synced_frost_manifest_sha256
             FROM territory_rollup_snapshots
             WHERE territory_id = ?1
               AND is_provisional = 1
               AND mesh_id NOT IN ('sus_cir', 'munic_consortia')
             ORDER BY valid_year DESC LIMIT 1",
            &[SqlParam::from(territory_id)],
        ) {
            let local_m: String = row.get(0).unwrap_or_default();
            let frost_m: Option<String> = row.get(1).ok().flatten();
            return Some((local_m, frost_m));
        }
        return None;
    }

    let municipal_tid = if level_opt.as_deref() == Some("municipality") {
        territory_id.to_owned()
    } else {
        let mut found = territory_id.to_owned();
        for _ in 0..8 {
            let Some(cid) = cursor_parent.take() else { break };
            if let Ok(Some(r)) = db.query_opt(
                "SELECT level, parent_id FROM territories WHERE id = ?1",
                &[SqlParam::from(cid.as_str())],
            ) {
                let lvl = r.get_opt_string(0).ok().flatten();
                cursor_parent = r.get_opt_string(1).ok().flatten();
                if lvl.as_deref().is_some_and(|l| l.eq_ignore_ascii_case("municipality")) {
                    found = cid;
                    break;
                }
            }
        }
        found
    };

    let check_nuclear_provisional = |tid: &str| -> bool {
        db.query_opt(
            "SELECT (
                EXISTS(SELECT 1 FROM territory_indicators WHERE territory_id = ?1 AND is_provisional = 1)
                OR EXISTS(SELECT 1 FROM budget_execution_loa WHERE territory_id = ?1 AND is_provisional = 1)
                OR EXISTS(SELECT 1 FROM territory_data_provenance WHERE territory_id = ?1 AND is_provisional = 1)
             )",
            &[SqlParam::from(tid)],
        )
        .ok()
        .flatten()
        .and_then(|r| r.get_i64(0).ok())
        .is_some_and(|v| v != 0)
    };

    if check_nuclear_provisional(territory_id)
        || (municipal_tid != territory_id && check_nuclear_provisional(&municipal_tid))
    {
        return Some((String::from("municipal-nuclear"), None));
    }

    if query_explicitly_targets_regional_scale(
        db,
        prompt,
        explicit_territory_id,
        explicit_territory_name,
    ) && let Ok(Some(row)) = db.query_opt(
        "SELECT rs.local_membership_manifest_sha256, rs.synced_frost_manifest_sha256
         FROM territory_closure tc
         JOIN territory_rollup_snapshots rs
           ON rs.mesh_id = tc.mesh_id AND rs.territory_id = tc.ancestor_id
         WHERE tc.descendant_id = ?1
           AND tc.mesh_id NOT IN ('sus_cir', 'munic_consortia')
           AND rs.is_provisional = 1
         ORDER BY rs.valid_year DESC, tc.depth ASC
         LIMIT 1",
        &[SqlParam::from(municipal_tid.as_str())],
    ) {
        let local_m: String = row.get(0).unwrap_or_default();
        let frost_m: Option<String> = row.get(1).ok().flatten();
        return Some((local_m, frost_m));
    }

    None
}

fn is_analytical_regional_level(level: &str) -> bool {
    matches!(
        level.trim().to_ascii_lowercase().as_str(),
        "macroregion"
            | "intermediate_region"
            | "immediate_region"
            | "metropolitan_region"
            | "health_region"
            | "intermunicipal_consortium"
            | "watershed_basin"
            | "biome"
            | "custom_zone"
    )
}

/// Resolves a Plano B regional context (`mesh_id` + `region_id`, or `territory_id` pointing
/// to an analytical regional node) into leaf municipality IDs via `territory_closure`,
/// strictly enforcing uni-mesh isolation (rejecting any cross-mesh intersection).
pub fn resolve_regional_harness_scope_db(
    db: &CivicSqlDb,
    mesh_id: Option<&str>,
    region_id: Option<&str>,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
) -> StoreResult<Option<RegionalHarnessScope>> {
    let req_mesh = mesh_id.map(str::trim).filter(|s| !s.is_empty());
    let req_region = region_id.map(str::trim).filter(|s| !s.is_empty());
    let req_tid = territory_id.map(str::trim).filter(|s| !s.is_empty());
    let req_mun = municipality_id.map(str::trim).filter(|s| !s.is_empty());

    if let Some(m) = req_mesh
        && (m.contains(',')
            || m.contains('+')
            || m.contains('|')
            || m.contains('&')
            || m.chars().any(char::is_whitespace)
            || m.eq_ignore_ascii_case("cross-mesh")
            || m.eq_ignore_ascii_case("all"))
    {
        return Err(StoreError::BadRequest(format!(
            "Interseção cross-mesh rejeitada em mesh_id ('{m}'): informe exatamente uma única malha territorial."
        )));
    }

    let lookup_level = |id: &str| -> StoreResult<Option<String>> {
        Ok(db
            .query_opt(
                "SELECT level FROM territories WHERE id = ?1",
                &[SqlParam::from(id)],
            )?
            .and_then(|r| r.get_opt_string(0).ok().flatten())
            .map(|s| s.to_ascii_lowercase()))
    };

    if req_mesh.is_none() && req_region.is_none() {
        if req_mun.is_some() {
            return Ok(None);
        }
        let Some(tid) = req_tid else {
            return Ok(None);
        };
        let Some(lvl) = lookup_level(tid)? else {
            return Ok(None);
        };
        if !is_analytical_regional_level(&lvl) {
            return Ok(None);
        }
    }

    let target_region = if let Some(r) = req_region {
        r
    } else if let Some(t) = req_tid {
        let lvl = lookup_level(t)?.ok_or_else(|| {
            StoreError::NotFound(format!("Território regional não encontrado: {t}"))
        })?;
        if matches!(
            lvl.as_str(),
            "municipality" | "rpa_or_district" | "neighborhood" | "census_tract" | "judicial_district" | "electoral_zone"
        ) {
            return Err(StoreError::BadRequest(format!(
                "Contexto regional com mesh_id exige region_id ou nó analítico do Plano B; '{t}' possui nível '{lvl}'."
            )));
        }
        t
    } else {
        return Err(StoreError::BadRequest(String::from(
            "Informe region_id ou territory_id regional junto com mesh_id.",
        )));
    };

    let target_level = lookup_level(target_region)?.ok_or_else(|| {
        StoreError::NotFound(format!("Região não encontrada: {target_region}"))
    })?;
    if matches!(
        target_level.as_str(),
        "municipality" | "rpa_or_district" | "neighborhood" | "census_tract" | "judicial_district" | "electoral_zone"
    ) {
        return Err(StoreError::BadRequest(format!(
            "Nó '{target_region}' (nível '{target_level}') não é um nó analítico regional do Plano B."
        )));
    }

    let mut extra_municipal_checks: Vec<&str> = Vec::new();
    for extra in [req_tid, req_mun].into_iter().flatten() {
        if extra == target_region {
            continue;
        }
        let extra_lvl = lookup_level(extra)?.ok_or_else(|| {
            StoreError::NotFound(format!("Território não encontrado: {extra}"))
        })?;
        if extra_lvl == "municipality" {
            extra_municipal_checks.push(extra);
        } else {
            return Err(StoreError::BadRequest(format!(
                "Interseção cross-mesh ou multirregional rejeitada entre '{target_region}' e '{extra}'."
            )));
        }
    }

    let mesh_rows = db.query_rows(
        "SELECT DISTINCT mesh_id FROM territory_closure WHERE ancestor_id = ?1 ORDER BY mesh_id ASC",
        &[SqlParam::from(target_region)],
    )?;
    let mut candidate_meshes: Vec<String> = Vec::with_capacity(mesh_rows.len());
    for r in mesh_rows {
        candidate_meshes.push(r.get_string(0)?);
    }

    let resolved_mesh_id = if let Some(explicit_mesh) = req_mesh {
        let mesh_exists = db
            .query_opt(
                "SELECT 1 FROM territory_meshes WHERE mesh_id = ?1",
                &[SqlParam::from(explicit_mesh)],
            )?
            .is_some();
        if !mesh_exists {
            return Err(StoreError::BadRequest(format!(
                "Malha territorial desconhecida: '{explicit_mesh}'."
            )));
        }
        if !candidate_meshes.iter().any(|m| m == explicit_mesh) {
            if !candidate_meshes.is_empty() {
                return Err(StoreError::BadRequest(format!(
                    "Interseção cross-mesh rejeitada: região '{target_region}' pertence à(s) malha(s) {candidate_meshes:?}, não a '{explicit_mesh}'."
                )));
            }
            return Err(StoreError::NotFound(format!(
                "Nenhum município-folha encontrado em territory_closure para '{target_region}' na malha '{explicit_mesh}'."
            )));
        }
        explicit_mesh.to_owned()
    } else if candidate_meshes.is_empty() {
        return Err(StoreError::NotFound(format!(
            "Região '{target_region}' não possui municípios-folha em territory_closure."
        )));
    } else if candidate_meshes.len() > 1 {
        return Err(StoreError::BadRequest(format!(
            "Interseção cross-mesh rejeitada: nó '{target_region}' participa de múltiplas malhas ({candidate_meshes:?}); especifique exatamente um mesh_id."
        )));
    } else {
        candidate_meshes.remove(0)
    };

    let leaf_rows = db.query_rows(
        "SELECT DISTINCT leaf.id
         FROM territory_closure tc
         JOIN territories leaf ON leaf.id = tc.descendant_id
         WHERE tc.mesh_id = ?1
           AND tc.ancestor_id = ?2
           AND leaf.level = 'municipality'
         ORDER BY leaf.id ASC",
        &[
            SqlParam::from(resolved_mesh_id.as_str()),
            SqlParam::from(target_region),
        ],
    )?;
    let mut leaf_territory_ids: Vec<String> = Vec::with_capacity(leaf_rows.len());
    for r in leaf_rows {
        leaf_territory_ids.push(r.get_string(0)?);
    }
    if leaf_territory_ids.is_empty() {
        return Err(StoreError::NotFound(format!(
            "Nenhum município-folha encontrado em territory_closure para '{target_region}' na malha '{resolved_mesh_id}'."
        )));
    }

    for mun_id in extra_municipal_checks {
        if !leaf_territory_ids.iter().any(|id| id == mun_id) {
            return Err(StoreError::BadRequest(format!(
                "Interseção cross-mesh ou escopo divergente rejeitado: município '{mun_id}' não pertence a '{target_region}' na malha '{resolved_mesh_id}'."
            )));
        }
    }

    Ok(Some(RegionalHarnessScope {
        mesh_id: resolved_mesh_id,
        region_id: target_region.to_owned(),
        leaf_territory_ids,
    }))
}

fn extract_policy_domains(text: &str) -> HashSet<&'static str> {
    let low = text.to_ascii_lowercase();
    let mut out = HashSet::new();
    const KNOWN_DOMAINS: &[&str] = &[
        "saude",
        "educacao",
        "saneamento",
        "assistencia_social",
        "infraestrutura",
        "seguranca",
        "orcamento",
        "meio_ambiente",
        "defesa_civil",
        "habitacao",
        "transporte",
        "trabalho",
    ];
    for &d in KNOWN_DOMAINS {
        if low.contains(d) {
            out.insert(d);
        }
    }
    if low.contains("sinisa") || low.contains("snis") || low.contains("agua") || low.contains("esgoto") {
        out.insert("saneamento");
    }
    if low.contains("datasus") || low.contains("fns") || low.contains("cnes") || low.contains("ubs") {
        out.insert("saude");
    }
    if low.contains("inep") || low.contains("ideb") || low.contains("pnae") || low.contains("fundeb") {
        out.insert("educacao");
    }
    if low.contains("suas") || low.contains("cras") || low.contains("cadunico") {
        out.insert("assistencia_social");
    }
    if low.contains("mte") || low.contains("lista_suja") {
        out.insert("trabalho");
    }
    if low.contains("s2id") || low.contains("cemaden") {
        out.insert("defesa_civil");
    }
    if low.contains("siconfi") || low.contains("loa") {
        out.insert("orcamento");
    }
    out
}

fn extract_ref_pair_tokens(ref_id: &str) -> HashSet<String> {
    let canon = canonical_evidence_ref_id(ref_id).to_ascii_lowercase();
    const GENERIC: &[&str] = &[
        "vec",
        "s3",
        "s3star",
        "prov",
        "contract",
        "ctr",
        "sig",
        "equiv",
        "resp",
        "omission",
        "resolution_confirmed",
        "contest_delta_zero",
        "dossier",
        "rep",
        "qsa",
        "alerts",
        "queue",
    ];
    canon
        .split(':')
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !GENERIC.contains(tok))
        .map(str::to_owned)
        .collect()
}

pub(super) fn merge_anti_alibi_vector_fde(
    collection: VectorCollection,
    base_fde: FdeState,
    ref_id: &str,
    provenance: EvidenceProvenanceClass,
    hit_territory_id: Option<&str>,
    hit_excerpt: &str,
    bundle: &EvidenceBundle,
) -> FdeState {
    let canon = canonical_evidence_ref_id(ref_id);
    let mut fde = base_fde;
    for existing in &bundle.sources_consulted {
        if canonical_evidence_ref_id(&existing.ref_id) == canon {
            match existing.fde.as_str() {
                "both" => {
                    return FdeState::Both;
                }
                "false" if !matches!(fde, FdeState::Both) => {
                    fde = FdeState::False;
                }
                "neither" if matches!(fde, FdeState::True) => {
                    fde = FdeState::Neither;
                }
                _ => {}
            }
        }
    }

    let territory_matches = match (hit_territory_id, bundle.territory_id.as_deref()) {
        (Some(ht), Some(bt)) => ht.trim().eq_ignore_ascii_case(bt.trim()),
        (Some(_), None) => false,
        (None, _) => true,
    };

    if collection == VectorCollection::ResponsesAndS3Star
        && territory_matches
        && provenance != EvidenceProvenanceClass::OfficialPrimary
        && matches!(fde, FdeState::True)
    {
        let ref_low = ref_id.trim().to_ascii_lowercase();
        let exc_low = hit_excerpt.to_ascii_lowercase();
        let hit_is_s3_or_mediated = ref_low.starts_with("vec:s3:")
            || ref_low.starts_with("vec:s3star:")
            || ref_low.starts_with("s3:")
            || ref_low.starts_with("s3star:")
            || ref_low.starts_with("vec:equiv:")
            || ref_low.starts_with("equiv:")
            || ref_low.starts_with("vec:omission:")
            || ref_low.starts_with("omission:")
            || exc_low.contains("irregularity_found")
            || exc_low.contains("access_denied")
            || exc_low.contains("mediacao_qualificada")
            || exc_low.contains("qualified_collective_mediation")
            || exc_low.contains("embargoed_pending_guarantor");

        let mut hit_domains = extract_policy_domains(ref_id);
        hit_domains.extend(extract_policy_domains(hit_excerpt));
        let hit_tokens = extract_ref_pair_tokens(ref_id);

        for existing in &bundle.sources_consulted {
            let marker = format!("[{}]", existing.ref_id);
            let ctx_line = bundle
                .context_lines
                .iter()
                .find(|l| l.contains(&marker))
                .map(String::as_str)
                .unwrap_or("");

            let mut existing_domains = extract_policy_domains(&existing.ref_id);
            existing_domains.extend(extract_policy_domains(&existing.label));
            existing_domains.extend(extract_policy_domains(ctx_line));
            let existing_tokens = extract_ref_pair_tokens(&existing.ref_id);

            let key_paired = (!hit_tokens.is_empty() && !hit_tokens.is_disjoint(&existing_tokens))
                || (!hit_domains.is_empty() && !hit_domains.is_disjoint(&existing_domains));
            if !key_paired {
                continue;
            }

            if existing.fde == "both" || existing.fde == "false" {
                return FdeState::Both;
            }

            let is_prov_zero_or_omission = existing.ref_id.starts_with("PROV:")
                && (ctx_line.contains("status=measured_zero")
                    || ctx_line.contains("status=entity_omission_verified")
                    || ctx_line.to_ascii_lowercase().contains("measured_zero"));
            if is_prov_zero_or_omission && hit_is_s3_or_mediated {
                return FdeState::Both;
            }
        }
    }
    fde
}

pub(super) fn seal_evidence_bundle(bundle: &mut EvidenceBundle, append_seal_error_note: bool) {
    let present_scores: Vec<i64> = bundle
        .site_scores
        .iter()
        .filter_map(|s| match s {
            Score::Present(v) => Some(*v),
            Score::Missing => None,
        })
        .collect();
    let (min_site_score, max_site_score) = if present_scores.is_empty() {
        (0, 0)
    } else {
        let min_v = present_scores.iter().copied().fold(i64::MAX, i64::min);
        let max_v = present_scores.iter().copied().fold(i64::MIN, i64::max).max(min_v);
        (min_v, max_v)
    };

    bundle.bounds = Bounds {
        lower_ppm: min_site_score,
        upper_ppm: max_site_score.max(min_site_score),
        capacity_ppm: DEFAULT_ACCEPT_PPM,
    };

    let thresholds = Thresholds {
        accept_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
    };
    let (tts_ms, ttr_eff_ms) = if bundle.vital_halt_triggered {
        let tts_c = bundle.tts_seconds.clamp(0, 999_999).saturating_mul(1_000);
        let ttr_c = bundle
            .ttr_seconds
            .unwrap_or(0)
            .clamp(0, 1_000_000)
            .saturating_mul(1_000)
            .max(tts_c + 1);
        (tts_c, ttr_c)
    } else {
        let ttr_c = bundle
            .ttr_seconds
            .unwrap_or(0)
            .clamp(0, 1_000_000)
            .saturating_mul(1_000);
        let tts_c = bundle
            .tts_seconds
            .clamp(0, 1_000_000)
            .saturating_mul(1_000)
            .max(ttr_c);
        (tts_c, ttr_c)
    };

    let fallback_site = match bundle.instrument {
        Instrument::Incomplete(site) => site,
        Instrument::Sealed(_) => GuardSite::T1Framing,
    };
    let reversible = !bundle.vital_halt_triggered && bundle.fde_summary.both_conflicts == 0;
    let (seal_error, regime) = match SealedState::seal_with_reversibility(
        ControlTape::Attested,
        bundle.bounds,
        bundle.instrument,
        thresholds,
        tts_ms,
        ttr_eff_ms,
        bundle.gov_channel_ok,
        reversible,
    ) {
        Ok(sealed_state) => (None, step(&sealed_state)),
        Err(err) => {
            if append_seal_error_note {
                bundle.archive_gaps.push(format!(
                    "Estado estocológico não selado ({err:?}); turno propagado como não-selado/Unparsable sem fabricação de leitura."
                ));
                bundle.context_lines.push(format!(
                    "[SYS:seal-error] Falha ao selar estado ({err:?}); nenhuma leitura sintética foi fabricada."
                ));
            }
            (Some(err), Regime::Quarantine(fallback_site))
        }
    };
    bundle.seal_error = seal_error;
    bundle.regime = regime;
}

/// Injects alerts from [`GoldDiagnosticsReport`] strictly as read-only lateral context
/// (`archive_gaps`, `fde_conflicts`, `context_lines`), without altering `site_scores` or `s_gov_ppm` (`CAP-48-5`).
pub fn enrich_bundle_with_gold_diagnostics(
    bundle: &mut EvidenceBundle,
    diag: &GoldDiagnosticsReport,
) {
    let tid_filter = bundle.territory_id.as_deref();
    let scoped_splits: Vec<_> = diag
        .splitting_clusters
        .iter()
        .filter(|cl| tid_filter.is_none_or(|t| cl.territory_id == t))
        .collect();
    let local_bunch = tid_filter.and_then(|t| {
        diag.threshold_bunching
            .territorial_bunching
            .iter()
            .find(|tb| tb.territory_id == t)
    });
    let bunch_alert = match tid_filter {
        Some(_) => local_bunch.is_some_and(|b| b.bunching_alert),
        None => diag.threshold_bunching.bunching_alert,
    };
    let brier_weak = diag
        .s3star_brier
        .as_ref()
        .is_some_and(|b| !b.beats_climatology || b.verification_bias_warning);
    let scoped_cross_unit_watches: Vec<_> = diag
        .cross_unit_domain_watches
        .iter()
        .filter(|w| tid_filter.is_none_or(|t| w.territory_id == t))
        .collect();
    let spot_brier_weak = diag.s3star_brier.as_ref().is_some_and(|b| {
        b.spot_check_low_sample_warning || b.spot_check_zero_event_upper_ppm.is_some()
    });

    if scoped_splits.is_empty()
        && !bunch_alert
        && !brier_weak
        && scoped_cross_unit_watches.is_empty()
        && !spot_brier_weak
    {
        return;
    }

    let dref = String::from("DIAG:s3star");
    if bundle.valid_ref_ids.insert(dref.clone()) {
        let diag_is_both =
            !scoped_splits.is_empty() || bunch_alert || !scoped_cross_unit_watches.is_empty();
        let fde_state = if diag_is_both {
            FdeState::Both
        } else {
            FdeState::Neither
        };
        bundle.sources_consulted.push(EvidenceSourceRef {
            ref_id: dref.clone(),
            label: format!("Diagnósticos Ouro S3* (época {})", diag.epoch_key),
            fde: String::from(fde_state.as_str()),
            sha256: None,
        });
        if diag_is_both {
            bundle.fde_summary.both_conflicts += 1;
        } else {
            bundle.fde_summary.neither_gaps += 1;
        }
    }

    if !scoped_splits.is_empty() {
        bundle.fde_conflicts.push(format!(
            "Fracionamento S3* detectado em {} cluster(s) por cnpj_root_8 (época {}).",
            scoped_splits.len(),
            diag.epoch_key
        ));
    }
    if !scoped_cross_unit_watches.is_empty() {
        bundle.fde_conflicts.push(format!(
            "Fracionamento entre órgãos/unidades em {} agrupamento(s) cnpj_root_8 × domínio abaixo do corte S3* (época {}).",
            scoped_cross_unit_watches.len(),
            diag.epoch_key
        ));
    }
    if bunch_alert {
        bundle.fde_conflicts.push(format!(
            "Alerta de bunching na banda [80%..120%] do limiar S3* (época {}).",
            diag.epoch_key
        ));
    }
    if let Some(ref brier) = diag.s3star_brier {
        if !brier.beats_climatology {
            bundle.archive_gaps.push(format!(
                "Brier S3* (BS={} ppm >= UNC={} ppm ou RES=0) ainda não supera climatologia; calibração de alertas em quarentena.",
                brier.brier_ppm, brier.uncertainty_ppm
            ));
        } else if brier.verification_bias_warning {
            bundle.archive_gaps.push(format!(
                "Brier S3* inclui {} vistoria(s) direcionada(s) além de {} spot-check(s) aleatório(s) (risco de viés de verificação).",
                brier.targeted_n, brier.spot_check_n
            ));
        }
        if brier.spot_check_low_sample_warning {
            bundle.archive_gaps.push(format!(
                "Amostra de spot-checks aleatórios S3* insuficiente (n={}; positivos={}).",
                brier.spot_check_n, brier.spot_check_positive_n
            ));
        }
        if let Some(upper_ppm) = brier.spot_check_zero_event_upper_ppm {
            bundle.archive_gaps.push(format!(
                "Cota superior de 95% para zero-evento em spot-checks S3*: {} ppm (bicaudal não inferior).",
                upper_ppm
            ));
        }
    }
    bundle.context_lines.push(format!(
        "[{dref}] clusters_fracionamento={}, cross_unit_watches={}, bunching_alert={}, brier_beats_climatology={:?}, spot_brier_weak={}",
        scoped_splits.len(),
        scoped_cross_unit_watches.len(),
        bunch_alert,
        diag.s3star_brier.as_ref().map(|b| b.beats_climatology),
        spot_brier_weak
    ));
}

/// Injects basin perimeter telemetry (`theta_basin_ppm`, `theta_basin_source`) strictly outside
/// `site_scores` / `M_Leontief` triad scores, preserving anti-ecological-fallacy isolation (`DEC-169`).
pub fn enrich_bundle_with_perimeter_theta(
    bundle: &mut EvidenceBundle,
    theta_basin_ppm: Option<i64>,
    theta_basin_source: Option<&str>,
) {
    let Some(src) = theta_basin_source.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let should_emit = (src == "direct_environmental"
        && theta_basin_ppm.is_some_and(|t| t < 500_000))
        || src.starts_with("uf_sanitation_proxy");
    if !should_emit {
        return;
    }

    let tref = String::from("DIAG:theta_basin");
    if bundle.valid_ref_ids.insert(tref.clone()) {
        bundle.sources_consulted.push(EvidenceSourceRef {
            ref_id: tref.clone(),
            label: format!("Telemetria perimetral externa theta_basin ({src})"),
            fde: String::from(FdeState::Neither.as_str()),
            sha256: None,
        });
        bundle.fde_summary.neither_gaps += 1;
    }

    if src == "direct_environmental" {
        if let Some(theta) = theta_basin_ppm {
            bundle.archive_gaps.push(format!(
                "Degradação ambiental/perimetral direta (theta_basin={theta} ppm < 500_000 ppm, fonte direct_environmental); monitorar pressão exógena sem alterar M_Leontief municipal."
            ));
            bundle.context_lines.push(format!(
                "[{tref}] theta_basin_ppm={theta}, theta_basin_source={src}, perimeter_degradation_advisory=true"
            ));
        }
    } else if src.starts_with("uf_sanitation_proxy") {
        bundle.archive_gaps.push(format!(
            "Ausência de telemetria ambiental municipal direta; trajetória usa proxy estadual ({src}) apenas como lacuna contextual, sem atribuir déficit estadual ao município."
        ));
        bundle.context_lines.push(format!(
            "[{tref}] theta_basin_ppm={:?}, theta_basin_source={src}, direct_environmental_telemetry_missing=true",
            theta_basin_ppm
        ));
    }
}

/// Enriches `EvidenceBundle` via hybrid BM25 + vector search on the Lakehouse under the 4
/// stochological locks (Zero PII, `NoGroundedEvidence` -> `FdeState::Neither`, Stevens Ordinal, and
/// `EmbeddingSpec` sealed in `receipt_sha256`), without ever altering `step(&State)` or `Leontief`.
pub async fn enrich_bundle_with_vector_lakehouse(
    bundle: &mut EvidenceBundle,
    prompt: &str,
    vector_store: &dyn capiba_lakehouse::vector::HybridVectorLakehousePort,
    embedder: &dyn capiba_lakehouse::vector::EmbeddingPort,
) {
    use capiba_lakehouse::vector::{
        EvidenceProvenanceClass, HybridRetrievalOutcome, VectorCollection, VectorScopeFilter,
    };

    let Ok(versions) = vector_store.collection_versions() else {
        return;
    };
    let active_cols: Vec<VectorCollection> = VectorCollection::ALL
        .into_iter()
        .filter(|col| versions.get(col.as_str()).copied().unwrap_or(0) > 0)
        .collect();
    if active_cols.is_empty() {
        return;
    }
    bundle.max_tools = bundle
        .max_tools
        .saturating_add(u8::try_from(active_cols.len()).unwrap_or(5));

    let Ok(vecs) = embedder.embed_batch(&[prompt]).await else {
        seal_evidence_bundle(bundle, false);
        return;
    };
    let Some(query_vec) = vecs.into_iter().next() else {
        seal_evidence_bundle(bundle, false);
        return;
    };

    let base_filter = VectorScopeFilter {
        territory_id: bundle.territory_id.clone(),
        ..VectorScopeFilter::default()
    };

    for col in active_cols {
        let is_multi_region_public_docs =
            col == VectorCollection::PublicDocuments && bundle.regional_scope.is_some();
        let (filter, top_k) = if is_multi_region_public_docs {
            let scope = bundle.regional_scope.as_ref().expect("checked is_some");
            let mut scope_ids = scope.leaf_territory_ids.clone();
            if !scope_ids.iter().any(|id| id == &scope.region_id) {
                scope_ids.push(scope.region_id.clone());
            }
            (
                VectorScopeFilter {
                    territory_id: None,
                    territory_ids: scope_ids,
                    ..VectorScopeFilter::default()
                },
                6_u16,
            )
        } else {
            (base_filter.clone(), 3_u16)
        };

        match vector_store
            .hybrid_search(col, embedder.spec(), prompt, &query_vec, &filter, top_k)
            .await
        {
            Ok(HybridRetrievalOutcome::Hits {
                dataset_version,
                embedding_spec_sha256,
                hits,
            }) => {
                bundle.tools_used = bundle.tools_used.saturating_add(1);
                for hit in hits {
                    let ref_id = format!("VEC:{}", hit.ref_id);
                    bundle.valid_ref_ids.insert(ref_id.clone());
                    let base_fde = match hit.provenance {
                        EvidenceProvenanceClass::OfficialPrimary
                        | EvidenceProvenanceClass::CorroboratedField => FdeState::True,
                        EvidenceProvenanceClass::UnverifiedLead => FdeState::Neither,
                    };
                    let fde = merge_anti_alibi_vector_fde(
                        col,
                        base_fde,
                        &ref_id,
                        hit.provenance,
                        hit.territory_id.as_deref(),
                        &hit.excerpt,
                        bundle,
                    );
                    let (label, ctx_line) = if is_multi_region_public_docs {
                        let scope = bundle.regional_scope.as_ref().expect("checked is_some");
                        let hit_terr = hit.territory_id.as_deref().unwrap_or(scope.region_id.as_str());
                        (
                            format!(
                                "Registros Administrativos Oficiais / PublicDocuments Multi-Região ({hit_terr}, #{}, v{dataset_version})",
                                hit.rank_ordinal
                            ),
                            format!(
                                "[{ref_id}] [Registros Administrativos Oficiais / PublicDocuments Multi-Região | contexto administrativo oficial não-causal | malha={} | região={} | território={hit_terr}] {}",
                                scope.mesh_id, scope.region_id, hit.excerpt
                            ),
                        )
                    } else {
                        (
                            format!("{} (#{}, v{})", col.as_str(), hit.rank_ordinal, dataset_version),
                            format!("[{ref_id}] {}", hit.excerpt),
                        )
                    };
                    bundle.sources_consulted.push(EvidenceSourceRef {
                        ref_id: ref_id.clone(),
                        label,
                        fde: String::from(fde.as_str()),
                        sha256: Some(hit.source_sha256_hex.clone()),
                    });
                    bundle.context_lines.push(ctx_line);
                    bundle.evidence_hashes.push(format!(
                        "vec:v{dataset_version}:{embedding_spec_sha256}:{}",
                        hit.source_sha256_hex
                    ));
                    match fde {
                        FdeState::Both => bundle.fde_summary.both_conflicts += 1,
                        FdeState::False => bundle.fde_summary.false_count += 1,
                        FdeState::Neither => bundle.fde_summary.neither_gaps += 1,
                        FdeState::True => bundle.fde_summary.true_count += 1,
                    }
                }
            }
            Ok(HybridRetrievalOutcome::NoGroundedEvidence { .. }) => {
                bundle.fde_summary.neither_gaps += 1;
                bundle.archive_gaps.push(format!(
                    "Busca vetorial híbrida em '{}' não encontrou evidência aterrada acima do corte mínimo (Codd ApplicableUnknown).",
                    col.as_str()
                ));
            }
            Err(_) => {}
        }
    }

    // Re-seal EvidenceBundle after vector enrichment (archive_gaps, tools_used, max_tools).
    seal_evidence_bundle(bundle, false);
}
