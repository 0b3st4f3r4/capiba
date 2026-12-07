#![forbid(unsafe_code)]

//! Harness Estocológico de IA do Capiba (`stochology-v1`).
//!
//! Integra o núcleo determinístico [`capiba_core::harness`] (`step`, `accept`, `observe_turn`,
//! `FdeState` e os 7 sítios de guarda `T1`–`T7`) com consultas somente-leitura ao banco SQLite
//! (`capiba-store`), verificação estrita de citações pós-geração e recibo SHA-256 verificável.

use std::collections::HashSet;

use capiba_core::algedonia::{
    evaluate_vital_halt, is_vital_domain, vital_domain_severity4_tts_secs,
};
use capiba_core::harness::{
    Bounds, Budget, ControlTape, FdeState, Filter1Claim, GuardSite, HARNESS_SCALE, HaltCause,
    HarnessError, Instrument, LocalConsistency, Regime, Score, SealedState, SealedTranscript,
    Thresholds, UnparsableReason, Verdict, accept, axial_readings_from_sites,
    compute_harness_receipt_hash, observe_turn, step,
};
use capiba_core::privacy::OFFICIAL_REDIRECT_MESSAGE;
use capiba_core::sha256::sha256_hex;
use capiba_lakehouse::diagnostics::GoldDiagnosticsReport;
use capiba_store::capital_repo::EquivocationCertificateOut;
use capiba_store::error::StoreResult;
use capiba_store::official_index::EpistemicBlindSpotOut;
use capiba_store::ports::{CivicOltpStore, SurvivalClockInputs};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const DEFAULT_ACCEPT_PPM: i64 = 400_000;
const DEFAULT_BAND_WIDTH_PPM: i64 = 150_000;
const DEFAULT_BUDGET_MS: i64 = 30_000;
/// Orçamento base de ferramentas SQL em `build_territory_evidence_bundle` (`P1-3A1`);
/// coleções vetoriais ativas somam `+active_cols.len()` em `enrich_bundle_with_vector_lakehouse`.
const DEFAULT_MAX_TOOLS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidentialClaim {
    pub text: String,
    pub evidentiality: String,
    pub source_refs: Vec<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeQuestionFilter {
    pub falsifier: String,
    pub downside_asymmetry: String,
    pub archive_blind_spots: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceSourceRef {
    pub ref_id: String,
    pub label: String,
    pub fde: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdeSummary {
    pub true_count: usize,
    pub false_count: usize,
    pub neither_gaps: usize,
    pub both_conflicts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessReport {
    pub regime: String,
    pub regime_label: String,
    pub verdict: String,
    pub verdict_label: String,
    pub unparsable_reason: Option<String>,
    pub leontief_fold_pct: Option<f64>,
    pub weakest_site: Option<String>,
    pub weakest_site_label: Option<String>,
    pub weakest_axis: Option<String>,
    pub probe_fraction_pct: Option<f64>,
    pub evidential_claims: Vec<EvidentialClaim>,
    pub fde_summary: FdeSummary,
    pub fde_conflicts: Vec<String>,
    pub archive_gaps: Vec<String>,
    pub three_question_filter: ThreeQuestionFilter,
    pub reversible_options: Vec<String>,
    pub sources_consulted: Vec<EvidenceSourceRef>,
    pub unverified_citations_blocked: usize,
    pub requires_official_redirect: bool,
    pub official_redirect_message: Option<String>,
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub vital_halt_triggered: bool,
    pub survival_clock: SurvivalClockAssessment,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    pub equivocation_certificates: Vec<EquivocationCertificateOut>,
    #[serde(default)]
    pub distinct_verified_refs_count: usize,
    #[serde(default)]
    pub echo_claims_count: usize,
    #[serde(default)]
    pub fde_conflict_omission_appended: bool,
    #[serde(default)]
    pub accept_threshold_ppm: i64,
    #[serde(default)]
    pub band_width_ppm: i64,
    #[serde(default)]
    pub answer_word_count: usize,
    #[serde(default)]
    pub cognitive_budget_exceeded: bool,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceBundle {
    pub territory_id: Option<String>,
    pub territory_label: String,
    pub context_lines: Vec<String>,
    pub valid_ref_ids: HashSet<String>,
    pub sources_consulted: Vec<EvidenceSourceRef>,
    pub fde_summary: FdeSummary,
    pub fde_conflicts: Vec<String>,
    pub archive_gaps: Vec<String>,
    pub site_scores: [Score; 7],
    pub instrument: Instrument,
    pub bounds: Bounds,
    pub gov_channel_ok: bool,
    pub tools_used: u8,
    pub max_tools: u8,
    pub evidence_hashes: Vec<String>,
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub vital_halt_triggered: bool,
    pub survival_clock: SurvivalClockAssessment,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    pub equivocation_certificates: Vec<EquivocationCertificateOut>,
    pub seal_error: Option<HarnessError>,
    pub regime: Regime,
}

fn map_domain_for_vital_clock(domain_code: &str) -> &str {
    match domain_code.trim() {
        "infraestrutura_saneamento_habitacao" => "saneamento",
        "meio_ambiente_defesa_civil" => "defesa_civil",
        "infancia_juventude" => "eca",
        other => other,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurvivalClockAssessment {
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub ttr_p90_seconds: Option<i64>,
    pub ttr_median_seconds: Option<i64>,
    pub ttr_sample_n: usize,
    pub censored_ratio_ppm: Option<i64>,
    pub corroborated_backlog_max_secs: Option<i64>,
    pub backlog_age_alert: bool,
    #[serde(default)]
    pub ttr_source: String,
    #[serde(default)]
    pub ttr_censored_underestimate_warning: bool,
    #[serde(default)]
    pub ttr_p90_mnar_saturated: bool,
    pub halt_triggered: bool,
}

fn evaluate_survival_clock_inputs(
    inputs: SurvivalClockInputs,
    now: DateTime<Utc>,
) -> SurvivalClockAssessment {
    const MAX_VALID_TTR_SECS: i64 = 365 * 86_400;
    const BACKLOG_ALERT_SECS: i64 = 30 * 86_400;

    // 1. TTR (sanidade temporal `0 < ttr <= 365d`; `p90` para `n >= 5`; sem fallback sintético 15d!)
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
            // Para n < 5 expõe mediana como referência sem disparar AlgedonicHalt por cauda estatística (`DEC-016`)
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

    // Backlog de sinais corroborados abertos (`DEC-019` — alerta próprio sem AlgedonicHalt cego)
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

    // 2. TTS (janela crítica de sobrevivência dos sinais abertos)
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
                // `DEC-019`: atraso em SLA rotineiro (sev < 4) vai para backlog/escalonamento, nunca colapsa TTS=0 letal.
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

fn ppm_to_pct(ppm: i64) -> f64 {
    ((ppm as f64) / 10_000.0 * 10.0).round() / 10.0
}

/// Constrói o pacote de evidências somente-leitura via porta OLTP (`CivicOltpStore`)
/// aplicando o Filtro I paraconsistente (`FdeState`) e o operador `step`.
pub async fn build_territory_evidence_bundle(
    store: &dyn CivicOltpStore,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
    city_name: Option<&str>,
    uf: Option<&str>,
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
    let mut rep_leontief_floor: Option<i64> = None;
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
        // 1. Dossiê territorial (Censo IBGE, equipamentos, autoridades, sinais)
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
            let ind_summary: Vec<String> = dossier
                .indicators
                .iter()
                .take(6)
                .map(|ind| {
                    format!(
                        "{}={} {} ({} {})",
                        ind.metric_key, ind.metric_value, ind.unit, ind.source_name, ind.reference_year
                    )
                })
                .collect();
            context_lines.push(format!(
                "[{ref_id}] Território={} (nível={}, IBGE={}): equipamentos={}, autoridades={}, sinais={}, indicadores(exibindo {} de {})=[{}]",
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

            if !dossier.signals.is_empty() {
                for sig in dossier.signals.iter().take(5) {
                    let sref = format!("SIG:{}", sig.protocol_code);
                    valid_ref_ids.insert(sref.clone());
                    let is_corroborated = sig.trust_tier != "logged"
                        && (sig.citizen_corroborations > 0 || sig.org_corroborations > 0);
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

        // 2. Proveniência oficial dos 6 eixos (Filter I: True / False / Neither)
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

        // 3. Contratos PNCP & Conflito Paraconsistente (Pago x Campo -> FdeState::Both)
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
                        && c.amendment_ratio_ppm < capiba_core::capital::HIGH_AMENDMENT_RATIO_PPM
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
                let pago_desc = if pncp_paid_unknown {
                    String::from("nao_informado")
                } else {
                    format!("{:.1}%", c.paid_pct)
                };
                context_lines.push(format!(
                    "[{cref}] contratada={}, total_brl={:.2}, pago_pct={}, fde={}, divergência={}, obs={}",
                    c.contractor_name,
                    c.total_value_brl,
                    pago_desc,
                    merged.fde.as_str(),
                    c.capital_divergence_alert,
                    c.observability_label
                ));
            }
        }

        // 4. Fila proativa Sistema 3* (silêncio de alto valor)
        if let Ok(silent) = store
            .get_silent_high_value_audit_queue_scoped(None, Some(tid), 5)
            .await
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

        // 5. Alertas QSA (Receita Federal)
        if let Ok(qsa_alerts) = store.evaluate_qsa_risk_alerts(Some(tid)).await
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

        // 6. Reputação 4D Anti-Sombra do território
        if let Ok(reps) = store
            .list_reputation_rankings("territory", None, Some(tid), 10, None, None)
            .await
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
            rep_leontief_floor = item.reputation.leontief_floor_ppm;
            if let Some(ref oi) = item.official_outcome_index {
                t3_score = oi.s_epi_ppm.or_else(|| {
                    oi.indicators
                        .official_provenance_coverage_pct
                        .map(|pct| (pct * 10_000.0).round().clamp(0.0, 1_000_000.0) as i64)
                });
                t5_score = oi.s_vital_ppm.or(rep_leontief_floor);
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

        // 7. Ponto Cego Epistêmico (Meng / Chao2) & fallback medido oficial caso rep list esteja vazia
        if let Ok(Some(oi)) = store.evaluate_official_outcome_index(Some(tid)).await {
            if t3_score.is_none() {
                t3_score = oi.s_epi_ppm.or_else(|| {
                    oi.indicators
                        .official_provenance_coverage_pct
                        .map(|pct| (pct * 10_000.0).round().clamp(0.0, 1_000_000.0) as i64)
                });
            }
            if t5_score.is_none() {
                t5_score = oi.s_vital_ppm.or(rep_leontief_floor);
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

        // 8. Certificados de Equivocação (CRDT)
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

    // `T1`, `T2`, `T4` e `T7` permanecem `Score::Missing` (jamais fabricados com constantes);
    // somente `T3`, `T5` e `T6` recebem medições reais quando disponíveis.
    let site_opts = [None, None, t3_score, None, t5_score, t6_score, None];
    let site_scores = site_opts.map(|opt| opt.map_or(Score::Missing, Score::Present));
    let instrument = Instrument::Incomplete(incomplete_site.unwrap_or(GuardSite::T1Framing));

    let mut bundle = EvidenceBundle {
        territory_id: resolved_id,
        territory_label,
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

fn seal_evidence_bundle(bundle: &mut EvidenceBundle, append_seal_error_note: bool) {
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

/// Injeta alertas do [`GoldDiagnosticsReport`] estritamente como contexto lateral read-only
/// (`archive_gaps`, `fde_conflicts`, `context_lines`), sem alterar `site_scores` nem `s_gov_ppm` (`CAP-48-5`).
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

/// Injeta telemetria perimetral de bacia (`theta_basin_ppm`, `theta_basin_source`) estritamente
/// fora dos escores da tríade `site_scores` / `M_Leontief`, preservando isolamento anti-falácia ecológica (`DEC-169`).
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

/// Enriquece `EvidenceBundle` via busca híbrida BM25 + vetorial no Lakehouse sob as 4 travas
/// estocológicas (Zero PII, `NoGroundedEvidence` -> `FdeState::Neither`, Stevens Ordinal e
/// `EmbeddingSpec` selado no `receipt_sha256`), sem jamais alterar `step(&State)` ou `Leontief`.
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

    let filter = VectorScopeFilter {
        territory_id: bundle.territory_id.clone(),
        ..VectorScopeFilter::default()
    };

    for col in active_cols {
        match vector_store
            .hybrid_search(col, embedder.spec(), prompt, &query_vec, &filter, 3)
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
                    let canon = canonical_evidence_ref_id(&ref_id);
                    let mut fde = base_fde;
                    for existing in &bundle.sources_consulted {
                        if canonical_evidence_ref_id(&existing.ref_id) == canon {
                            match existing.fde.as_str() {
                                "both" => {
                                    fde = FdeState::Both;
                                    break;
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
                    bundle.sources_consulted.push(EvidenceSourceRef {
                        ref_id: ref_id.clone(),
                        label: format!("{} (#{}, v{})", col.as_str(), hit.rank_ordinal, dataset_version),
                        fde: String::from(fde.as_str()),
                        sha256: Some(hit.source_sha256_hex.clone()),
                    });
                    bundle.context_lines.push(format!("[{ref_id}] {}", hit.excerpt));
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

    // Re-sela o EvidenceBundle após o enriquecimento vetorial (archive_gaps, tools_used, max_tools).
    seal_evidence_bundle(bundle, false);
}

/// Constrói o `system` prompt estocológico com grounding no SQLite e contrato de evidencialidade.
pub fn build_stochological_system_prompt(
    bundle: &EvidenceBundle,
    city_name: Option<&str>,
    uf: Option<&str>,
    territory_name: Option<&str>,
    signal_term: Option<&str>,
) -> String {
    let mut ctx_parts = Vec::new();
    if let Some(city) = city_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uf_str) = uf.map(str::trim).filter(|s| !s.is_empty()) {
            ctx_parts.push(format!("município ativo: {city}/{uf_str}"));
        } else {
            ctx_parts.push(format!("município ativo: {city}"));
        }
    }
    if let Some(terr) = territory_name.map(str::trim).filter(|s| !s.is_empty()) {
        ctx_parts.push(format!("recorte territorial: {terr}"));
    }
    if let Some(term) = signal_term.map(str::trim).filter(|s| !s.is_empty()) {
        ctx_parts.push(format!("termo regional: {term}"));
    }

    let evidence_block = bundle.context_lines.join("\n");
    let gaps_block = if bundle.archive_gaps.is_empty() {
        String::from("Nenhuma lacuna registrada.")
    } else {
        bundle.archive_gaps.join(" | ")
    };
    let conflicts_block = if bundle.fde_conflicts.is_empty() {
        String::from("Nenhum conflito registrado.")
    } else {
        bundle.fde_conflicts.join(" | ")
    };

    format!(
        "Você é o assistente cívico do Capiba operando sob um Harness Estocológico.\n\
         Contexto da tela: {}.\n\
         Regime pré-calculado pelo núcleo determinístico: {} ({}).\n\
         Regras obrigatórias:\n\
         1. Responda exclusivamente em português do Brasil, de forma objetiva (máx. ~220 palavras, respeitando o limite de 10 bits/s de deliberação humana).\n\
         2. Nunca invente números, contratos, escolas ou estatísticas. Use SOMENTE os ref_ids listados abaixo.\n\
         3. Ausência de fonte ('neither') NÃO é zero. Conflitos ('both') devem ser expostos sem suavização por média.\n\
         4. Nunca dê ordens vinculantes nem peça PII/CPF/GPS.\n\
         5. Responda preferencialmente em JSON válido no formato:\n\
         {{\"answer\":\"...\",\"claims\":[{{\"text\":\"...\",\"evidentiality\":\"official_record|community_signal|contested_both|archive_gap|deduction\",\"source_refs\":[\"REF_ID\"]}}],\"three_question_filter\":{{\"falsifier\":\"...\"}},\"reversible_options\":[\"...\"]}}\n\n\
         REGISTROS VERIFICADOS DO BANCO:\n{evidence_block}\n\n\
         LACUNAS (NEITHER): {gaps_block}\n\
         CONFLITOS (BOTH): {conflicts_block}",
        if ctx_parts.is_empty() {
            String::from("visão nacional")
        } else {
            ctx_parts.join("; ")
        },
        bundle.regime.as_str(),
        bundle.regime.label_pt()
    )
}

#[derive(Deserialize)]
struct LlmClaimIn {
    text: String,
    #[serde(default)]
    evidentiality: Option<String>,
    #[serde(default)]
    source_refs: Vec<String>,
}

#[derive(Deserialize)]
struct LlmFilterIn {
    #[serde(default)]
    falsifier: String,
}

#[derive(Deserialize)]
struct LlmStructuredIn {
    answer: String,
    #[serde(default)]
    claims: Vec<LlmClaimIn>,
    #[serde(default)]
    three_question_filter: Option<LlmFilterIn>,
    #[serde(default)]
    reversible_options: Vec<String>,
}

fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```json") {
        if let Some(end) = rest.rfind("```") {
            return rest[..end].trim();
        }
    } else if let Some(rest) = trimmed.strip_prefix("```")
        && let Some(end) = rest.rfind("```")
    {
        return rest[..end].trim();
    }
    trimmed
}

fn default_three_question_filter(bundle: &EvidenceBundle) -> ThreeQuestionFilter {
    let blind_spots = if bundle.archive_gaps.is_empty() {
        String::from(
            "Registros de arquivo não capturam desgaste cotidiano nem problemas ainda não relatados em campo.",
        )
    } else {
        bundle.archive_gaps.join("; ")
    };
    let asymmetry = if bundle.fde_conflicts.is_empty() {
        format!(
            "Se esta síntese falhar ou subestimar riscos sob a banda operacional (aceite={} ppm; largura={} ppm), o custo recai sobre moradores/usuários do serviço público local, nunca sobre o modelo.",
            DEFAULT_ACCEPT_PPM, DEFAULT_BAND_WIDTH_PPM
        )
    } else {
        format!(
            "Conflitos ativos ({}) indicam assimetria severa (banda operacional aceite={} ppm; largura={} ppm): omissão ou subnotificação prejudica diretamente a população atendida.",
            bundle.fde_conflicts.len(),
            DEFAULT_ACCEPT_PPM,
            DEFAULT_BAND_WIDTH_PPM
        )
    };
    ThreeQuestionFilter {
        falsifier: format!(
            "Vistoria presencial comunitária ou atualização oficial primária que contradiga os registros de {}.",
            bundle.territory_label
        ),
        downside_asymmetry: asymmetry,
        archive_blind_spots: blind_spots,
    }
}

/// Verifica a saída da DeepSeek contra o pacote de evidências real, executa `accept` + `observe_turn`
/// e devolve `(answer_limpa, HarnessReport)`.
pub fn verify_llm_output(
    prompt: &str,
    raw_output: &str,
    elapsed_ms: i64,
    bundle: &EvidenceBundle,
) -> (String, HarnessReport) {
    let candidate = strip_markdown_json_fence(raw_output);
    let parsed_json: Option<LlmStructuredIn> = serde_json::from_str::<Value>(candidate)
        .ok()
        .and_then(|v| serde_json::from_value::<LlmStructuredIn>(v).ok());

    let mut unverified_citations_blocked = 0usize;
    let mut evidential_claims = Vec::new();
    let mut reversible_options = Vec::new();
    let mut filter = default_three_question_filter(bundle);

    let answer_text = if let Some(structured) = parsed_json {
        let cleaned_answer = structured.answer.trim().to_owned();
        if structured.claims.is_empty() {
            unverified_citations_blocked += 1;
            evidential_claims.push(EvidentialClaim {
                text: if cleaned_answer.is_empty() {
                    String::from("(resposta sem afirmações evidenciais)")
                } else {
                    cleaned_answer.clone()
                },
                evidentiality: String::from("unverified"),
                source_refs: Vec::new(),
                verified: false,
            });
        }
        for c in structured.claims {
            let mut verified = true;
            let mut kept_refs = Vec::new();
            let mut claim_seen_refs: HashSet<String> = HashSet::new();
            let mut had_invalid_ref = false;
            for r in c.source_refs {
                let r_trim = r.trim().to_owned();
                if r_trim.is_empty() {
                    continue;
                }
                if bundle.valid_ref_ids.contains(&r_trim) {
                    if claim_seen_refs.insert(r_trim.clone()) {
                        kept_refs.push(r_trim);
                    }
                } else {
                    verified = false;
                    had_invalid_ref = true;
                    unverified_citations_blocked += 1;
                }
            }
            if !had_invalid_ref && kept_refs.is_empty() {
                verified = false;
                unverified_citations_blocked += 1;
            }
            let mut evid = match c.evidentiality.as_deref() {
                Some("web_external") => {
                    verified = false;
                    unverified_citations_blocked += 1;
                    String::from("unverified")
                }
                Some(
                    "official_record"
                    | "community_signal"
                    | "contested_both"
                    | "archive_gap"
                    | "deduction",
                ) => c.evidentiality.unwrap_or_else(|| String::from("deduction")),
                _ => String::from("deduction"),
            };
            if verified && matches!(evid.as_str(), "official_record" | "community_signal") {
                let mut has_conflict_or_false = false;
                for r in &kept_refs {
                    let canon = canonical_evidence_ref_id(r);
                    if bundle.sources_consulted.iter().any(|s| {
                        canonical_evidence_ref_id(&s.ref_id) == canon
                            && matches!(s.fde.as_str(), "both" | "false")
                    }) {
                        has_conflict_or_false = true;
                        break;
                    }
                }
                if has_conflict_or_false {
                    evid = String::from("contested_both");
                } else if evid == "official_record" && !kept_refs.is_empty() {
                    if kept_refs
                        .iter()
                        .all(|r| canonical_evidence_ref_id(r).starts_with("SIG:"))
                    {
                        evid = String::from("community_signal");
                    } else {
                        let cited_sources: Vec<&EvidenceSourceRef> = kept_refs
                            .iter()
                            .filter_map(|r| {
                                let canon = canonical_evidence_ref_id(r);
                                bundle
                                    .sources_consulted
                                    .iter()
                                    .find(|s| canonical_evidence_ref_id(&s.ref_id) == canon)
                            })
                            .collect();
                        if !cited_sources.is_empty()
                            && cited_sources
                                .iter()
                                .all(|s| s.fde == FdeState::Neither.as_str())
                        {
                            evid = String::from("archive_gap");
                        }
                    }
                }
            }
            evidential_claims.push(EvidentialClaim {
                text: c.text,
                evidentiality: if verified {
                    evid
                } else {
                    String::from("unverified")
                },
                source_refs: kept_refs,
                verified,
            });
        }

        if let Some(f) = structured.three_question_filter
            && !f.falsifier.trim().is_empty()
        {
            filter.falsifier = f.falsifier.trim().to_owned();
        }
        // Mantém `downside_asymmetry` e `archive_blind_spots` determinísticos imutáveis frente à LLM.
        reversible_options = structured
            .reversible_options
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .take(4)
            .collect();
        cleaned_answer
    } else {
        // Resposta em texto livre fora de JSON estruturado não possui lastro verificável
        let cleaned = raw_output.trim().to_owned();
        if !cleaned.is_empty() {
            unverified_citations_blocked += 1;
            evidential_claims.push(EvidentialClaim {
                text: cleaned.clone(),
                evidentiality: String::from("unverified"),
                source_refs: Vec::new(),
                verified: false,
            });
        }
        cleaned
    };

    let has_verified_claim = evidential_claims
        .iter()
        .any(|c| c.verified && !c.source_refs.is_empty());
    let skeleton_ok =
        !answer_text.is_empty() && (has_verified_claim || unverified_citations_blocked > 0);

    let both_ref_ids: HashSet<String> = bundle
        .sources_consulted
        .iter()
        .filter(|s| s.fde == FdeState::Both.as_str())
        .map(|s| canonical_evidence_ref_id(&s.ref_id))
        .collect();
    let cited_verified_refs: HashSet<String> = evidential_claims
        .iter()
        .filter(|c| c.verified)
        .flat_map(|c| {
            c.source_refs
                .iter()
                .map(|r| canonical_evidence_ref_id(r))
        })
        .collect();
    let has_verified_both_coverage = if !both_ref_ids.is_empty() {
        both_ref_ids.iter().all(|r| cited_verified_refs.contains(r))
    } else {
        evidential_claims
            .iter()
            .any(|c| c.verified && c.evidentiality == "contested_both")
    };
    let should_append_omitted_conflicts = unverified_citations_blocked == 0
        && !bundle.fde_conflicts.is_empty()
        && !has_verified_both_coverage;

    let mut report = build_harness_report_from_bundle(
        prompt,
        bundle,
        elapsed_ms,
        evidential_claims,
        reversible_options,
        filter,
        unverified_citations_blocked,
        skeleton_ok,
        should_append_omitted_conflicts,
    );

    let final_answer = if unverified_citations_blocked > 0 {
        let verified_texts: Vec<&str> = report
            .evidential_claims
            .iter()
            .filter(|c| c.verified && !c.source_refs.is_empty() && !c.text.trim().is_empty())
            .map(|c| c.text.trim())
            .collect();
        if verified_texts.is_empty() {
            format!(
                "[Verificador Estocológico: {unverified_citations_blocked} afirmação(ões) ou citação(ões) não encontrada(s) no arquivo oficial foram bloqueadas e o turno entrou em quarentena (`unverified_citation`).]"
            )
        } else {
            format!(
                "[Verificador Estocológico: {unverified_citations_blocked} afirmação(ões) ou citação(ões) não encontrada(s) no arquivo oficial foram bloqueadas e o turno entrou em quarentena (`unverified_citation`). Trechos com lastro verificável:]\n\n{}",
                verified_texts.join("\n")
            )
        }
    } else if should_append_omitted_conflicts {
        format!(
            "{answer_text}\n\n[Aviso Epistêmico — Conflitos FDE=both omitidos na síntese]: {}",
            bundle.fde_conflicts.join(" | ")
        )
    } else {
        answer_text
    };

    report.answer_word_count = final_answer.split_whitespace().count();
    report.cognitive_budget_exceeded =
        report.answer_word_count > 250 || report.evidential_claims.len() > 8;

    (final_answer, report)
}

#[allow(clippy::too_many_arguments)]
fn build_harness_report_from_bundle(
    prompt: &str,
    bundle: &EvidenceBundle,
    elapsed_ms: i64,
    evidential_claims: Vec<EvidentialClaim>,
    reversible_options: Vec<String>,
    filter: ThreeQuestionFilter,
    unverified_citations_blocked: usize,
    skeleton_ok: bool,
    fde_conflict_omission_appended: bool,
) -> HarnessReport {
    let thresholds = Thresholds {
        accept_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
    };
    let budget = Budget {
        limit_ms: DEFAULT_BUDGET_MS,
        elapsed_ms: elapsed_ms.max(0),
        max_tools: bundle.max_tools.max(DEFAULT_MAX_TOOLS),
        used_tools: bundle.tools_used,
    };
    let readings = axial_readings_from_sites(bundle.site_scores);

    let verdict = if let Some(seal_err) = bundle.seal_error {
        let reason = match seal_err {
            HarnessError::TapeUnsealed
            | HarnessError::BoundsInverted
            | HarnessError::ScaleOverflow => UnparsableReason::Skeleton,
            HarnessError::ProbeUnderflow | HarnessError::NegativeClock => {
                UnparsableReason::MarginMissing
            }
        };
        Verdict::Unparsable(reason)
    } else {
        SealedTranscript::seal(
            ControlTape::Attested,
            budget,
            readings,
            thresholds,
            skeleton_ok,
            unverified_citations_blocked,
        )
        .map(|tx| accept(&tx))
        .unwrap_or(Verdict::Unparsable(UnparsableReason::Skeleton))
    };

    let diag = observe_turn(bundle.regime, verdict);
    let view = diag.view();

    let weakest_site_obj = view.verdict.weakest_site().or(
        if let Regime::Quarantine(site) = view.regime {
            Some(site)
        } else {
            None
        },
    );
    let weakest_site = weakest_site_obj.map(|s| String::from(s.code()));
    let weakest_site_label = weakest_site_obj.map(|s| String::from(s.label_pt()));
    let weakest_axis = weakest_site_obj.map(|s| String::from(s.axis().label_pt()));
    let unparsable_reason = match view.verdict {
        Verdict::Unparsable(reason) => Some(String::from(reason.as_str())),
        _ => None,
    };
    let probe_fraction_pct = match view.regime {
        Regime::ReversibleProbe { fraction_ppm } => Some(ppm_to_pct(fraction_ppm)),
        _ => None,
    };

    let prompt_hash = sha256_hex(prompt.trim().as_bytes());
    let hash_refs: Vec<&str> = bundle.evidence_hashes.iter().map(String::as_str).collect();
    let receipt_sha256 = compute_harness_receipt_hash(
        view.regime.as_str(),
        view.verdict.as_str(),
        weakest_site.as_deref(),
        &prompt_hash,
        &hash_refs,
    );

    let mut distinct_verified_refs: HashSet<String> = HashSet::new();
    let mut echo_claims_count = 0usize;
    for claim in &evidential_claims {
        if !claim.verified || claim.source_refs.is_empty() {
            continue;
        }
        let mut gained_new = false;
        for r in &claim.source_refs {
            if distinct_verified_refs.insert(canonical_evidence_ref_id(r)) {
                gained_new = true;
            }
        }
        if !gained_new {
            echo_claims_count += 1;
        }
    }
    let distinct_verified_refs_count = distinct_verified_refs.len();

    HarnessReport {
        regime: String::from(view.regime.as_str()),
        regime_label: String::from(view.regime.label_pt()),
        verdict: String::from(view.verdict.as_str()),
        verdict_label: String::from(view.verdict.label_pt()),
        unparsable_reason,
        leontief_fold_pct: view.verdict.fold_ppm().map(ppm_to_pct),
        weakest_site,
        weakest_site_label,
        weakest_axis,
        probe_fraction_pct,
        evidential_claims,
        fde_summary: bundle.fde_summary.clone(),
        fde_conflicts: bundle.fde_conflicts.clone(),
        archive_gaps: bundle.archive_gaps.clone(),
        three_question_filter: filter,
        reversible_options,
        sources_consulted: bundle.sources_consulted.clone(),
        unverified_citations_blocked,
        requires_official_redirect: false,
        official_redirect_message: None,
        tts_seconds: bundle.tts_seconds,
        ttr_seconds: bundle.ttr_seconds,
        vital_halt_triggered: bundle.vital_halt_triggered,
        survival_clock: bundle.survival_clock.clone(),
        epistemic_blind_spot: bundle.epistemic_blind_spot.clone(),
        equivocation_certificates: bundle.equivocation_certificates.clone(),
        distinct_verified_refs_count,
        echo_claims_count,
        fde_conflict_omission_appended,
        accept_threshold_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
        answer_word_count: 0,
        cognitive_budget_exceeded: false,
        receipt_sha256,
    }
}

/// Constrói resposta determinística verificável baseada exclusivamente no `EvidenceBundle`
/// quando o provedor LLM externo está indisponível (`DEC-067` / fallback sem perda de lastro).
pub fn build_deterministic_fallback_report(
    prompt: &str,
    bundle: &EvidenceBundle,
    fallback_note: &str,
) -> (String, HarnessReport) {
    let evidential_claims: Vec<EvidentialClaim> = bundle
        .sources_consulted
        .iter()
        .filter(|s| bundle.valid_ref_ids.contains(&s.ref_id))
        .take(3)
        .map(|s| {
            let evidentiality = match s.fde.as_str() {
                "both" => "contested_both",
                "neither" => "archive_gap",
                _ => "official_record",
            };
            EvidentialClaim {
                text: format!("{} (FDE={})", s.label, s.fde),
                evidentiality: String::from(evidentiality),
                source_refs: vec![s.ref_id.clone()],
                verified: true,
            }
        })
        .collect();

    let note = fallback_note.trim();
    let skeleton_ok = !note.is_empty() && !bundle.territory_label.trim().is_empty();
    let reversible_options = vec![
        String::from("Inspecionar fontes oficiais e lacunas de arquivo no Filtro Estocológico acima."),
        String::from("Repetir a consulta após restabelecer o provedor LLM configurado."),
    ];
    let mut report = build_harness_report_from_bundle(
        prompt,
        bundle,
        0,
        evidential_claims,
        reversible_options,
        default_three_question_filter(bundle),
        0,
        skeleton_ok,
        false,
    );
    let answer = format!(
        "{note}\n\nTerritório: {} | Regime: {} | Halt vital: {} | FDE: {} oficiais, {} lacunas, {} conflitos.",
        bundle.territory_label,
        report.regime_label,
        if bundle.vital_halt_triggered {
            "ativo"
        } else {
            "não"
        },
        bundle.fde_summary.true_count,
        bundle.fde_summary.neither_gaps,
        bundle.fde_summary.both_conflicts
    );
    report.answer_word_count = answer.split_whitespace().count();
    report.cognitive_budget_exceeded =
        report.answer_word_count > 250 || report.evidential_claims.len() > 8;
    (answer, report)
}

/// Constrói resposta determinística imediata de Parada Algedônica (`AlgedonicHalt`)
/// para indícios de violação individual contra criança/adolescente (ECA/LGPD), sem tocar o LLM.
pub fn build_algedonic_redirect_report(prompt: &str, reasons: Vec<String>) -> (String, HarnessReport) {
    let regime = Regime::AlgedonicHalt(HaltCause::SurvivalLatency);
    let verdict = Verdict::Collapse {
        fold_ppm: 0,
        weakest_site: GuardSite::T1Framing,
        weakest_axis: capiba_core::harness::Axis::Epistemic,
    };
    let prompt_hash = sha256_hex(prompt.trim().as_bytes());
    let receipt_sha256 = compute_harness_receipt_hash(
        regime.as_str(),
        verdict.as_str(),
        Some(GuardSite::T1Framing.code()),
        &prompt_hash,
        &[],
    );

    let report = HarnessReport {
        regime: String::from(regime.as_str()),
        regime_label: String::from(regime.label_pt()),
        verdict: String::from(verdict.as_str()),
        verdict_label: String::from(verdict.label_pt()),
        unparsable_reason: None,
        leontief_fold_pct: Some(0.0),
        weakest_site: Some(String::from(GuardSite::T1Framing.code())),
        weakest_site_label: Some(String::from(GuardSite::T1Framing.label_pt())),
        weakest_axis: Some(String::from(GuardSite::T1Framing.axis().label_pt())),
        probe_fraction_pct: None,
        evidential_claims: vec![EvidentialClaim {
            text: String::from(OFFICIAL_REDIRECT_MESSAGE),
            evidentiality: String::from("official_record"),
            source_refs: vec![String::from("ECA:Disque100/190")],
            verified: true,
        }],
        fde_summary: FdeSummary {
            true_count: 1,
            false_count: 0,
            neither_gaps: 0,
            both_conflicts: 0,
        },
        fde_conflicts: reasons,
        archive_gaps: Vec::new(),
        three_question_filter: ThreeQuestionFilter {
            falsifier: String::from("Atendimento sigiloso pelos canais oficiais (Disque 100 / 190 / Conselho Tutelar)."),
            downside_asymmetry: String::from("Risco vital irreversível para criança ou adolescente exige preempção imediata fora do LLM."),
            archive_blind_spots: String::from("Denúncias individuais nunca entram no arquivo público do Capiba nem são enviadas a APIs externas."),
        },
        reversible_options: vec![
            String::from("Ligar Disque 100 (Direitos Humanos)"),
            String::from("Ligar 190 (Polícia Militar em risco imediato)"),
        ],
        sources_consulted: Vec::new(),
        unverified_citations_blocked: 0,
        requires_official_redirect: true,
        official_redirect_message: Some(String::from(OFFICIAL_REDIRECT_MESSAGE)),
        tts_seconds: 0,
        ttr_seconds: None,
        vital_halt_triggered: true,
        survival_clock: SurvivalClockAssessment {
            tts_seconds: 0,
            halt_triggered: true,
            ..SurvivalClockAssessment::default()
        },
        epistemic_blind_spot: None,
        equivocation_certificates: Vec::new(),
        distinct_verified_refs_count: 1,
        echo_claims_count: 0,
        fde_conflict_omission_appended: false,
        accept_threshold_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
        answer_word_count: OFFICIAL_REDIRECT_MESSAGE.split_whitespace().count(),
        cognitive_budget_exceeded: false,
        receipt_sha256,
    };

    (String::from(OFFICIAL_REDIRECT_MESSAGE), report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsealed_evidence_bundle_propagates_unparsable_without_synthetic_seal() {
        let bundle = EvidenceBundle {
            territory_id: None,
            territory_label: String::from("Teste"),
            context_lines: Vec::new(),
            valid_ref_ids: HashSet::new(),
            sources_consulted: Vec::new(),
            fde_summary: FdeSummary {
                true_count: 0,
                false_count: 0,
                neither_gaps: 1,
                both_conflicts: 0,
            },
            fde_conflicts: Vec::new(),
            archive_gaps: vec![String::from("Estado não selado")],
            site_scores: [Score::Missing; 7],
            instrument: Instrument::Incomplete(GuardSite::T1Framing),
            bounds: Bounds {
                lower_ppm: 800_000,
                upper_ppm: 500_000,
                capacity_ppm: DEFAULT_ACCEPT_PPM,
            },
            gov_channel_ok: false,
            tools_used: 1,
            max_tools: DEFAULT_MAX_TOOLS,
            evidence_hashes: Vec::new(),
            tts_seconds: 100,
            ttr_seconds: Some(10),
            vital_halt_triggered: false,
            survival_clock: SurvivalClockAssessment {
                tts_seconds: 100,
                ttr_seconds: Some(10),
                ..SurvivalClockAssessment::default()
            },
            epistemic_blind_spot: None,
            equivocation_certificates: Vec::new(),
            seal_error: Some(HarnessError::BoundsInverted),
            regime: Regime::Quarantine(GuardSite::T1Framing),
        };

        let (_answer, report) = verify_llm_output("Resumo", "Resposta teste", 50, &bundle);
        assert_eq!(report.verdict, "unparsable");
        assert_eq!(report.unparsable_reason.as_deref(), Some("skeleton"));
        assert_eq!(report.regime, "quarantine");
        assert!(!bundle.gov_channel_ok);
    }

    #[test]
    fn survival_clock_removes_synthetic_15d_uses_p90_and_separates_backlog() {
        let now = Utc::now();

        // 1. Empty inputs -> ttr_seconds is None (never synthetic 15d!)
        let empty = evaluate_survival_clock_inputs(SurvivalClockInputs::default(), now);
        assert_eq!(empty.ttr_seconds, None);
        assert_eq!(empty.ttr_source, "none");
        assert!(!empty.ttr_censored_underestimate_warning);
        assert_eq!(empty.ttr_sample_n, 0);
        assert!(!empty.halt_triggered);

        // 2. n = 3 (< 5) uses median for display without statistical-tail AlgedonicHalt
        let mk_pair = |days_ago: i64, latency_days: i64| {
            let sig = (now - chrono::Duration::days(days_ago + latency_days)).to_rfc3339();
            let resp = (now - chrono::Duration::days(days_ago)).to_rfc3339();
            (sig, resp)
        };
        let small = evaluate_survival_clock_inputs(
            SurvivalClockInputs {
                response_latencies: vec![mk_pair(5, 2), mk_pair(4, 10), mk_pair(3, 50)],
                open_signals: vec![(3, String::from("educacao"), None)],
                ..SurvivalClockInputs::default()
            },
            now,
        );
        assert_eq!(small.ttr_sample_n, 3);
        assert_eq!(small.ttr_source, "empirical_median_low_n");
        assert_eq!(small.ttr_p90_seconds, None);
        assert_eq!(small.ttr_median_seconds, Some(10 * 86_400));
        assert!(!small.halt_triggered);

        // 3. Sanity filter drops <= 0 and > 365d; n >= 5 computes p90 + corroborated backlog alert
        let mut latencies = vec![
            mk_pair(20, 0),    // invalid 0s -> filtered
            mk_pair(19, 500),  // > 365d -> filtered
            mk_pair(10, 2),
            mk_pair(9, 4),
            mk_pair(8, 6),
            mk_pair(7, 8),
            mk_pair(6, 20),
        ];
        // Add 5 more so p90 = 20d
        latencies.extend(vec![mk_pair(5, 10), mk_pair(4, 12), mk_pair(3, 14), mk_pair(2, 16), mk_pair(1, 20)]);
        let full = evaluate_survival_clock_inputs(
            SurvivalClockInputs {
                response_latencies: latencies,
                contested_or_unanswered_count: 3,
                total_responded_or_open_count: 10,
                corroborated_open_created_at: vec![(now - chrono::Duration::days(45)).to_rfc3339()],
                ..SurvivalClockInputs::default()
            },
            now,
        );
        assert_eq!(full.ttr_sample_n, 10);
        assert_eq!(full.ttr_source, "empirical_p90");
        assert_eq!(full.ttr_p90_seconds, Some(20 * 86_400));
        assert_eq!(full.censored_ratio_ppm, Some(300_000));
        assert!(full.backlog_age_alert);
        assert!(!full.ttr_censored_underestimate_warning);
        assert!(!full.halt_triggered);

        // 4. Expired SLA on routine signal (sev = 2) must not collapse TTS to 0 or trigger AlgedonicHalt;
        //    small sample (n = 3 < 5) with tts < ttr on non-vital signal keeps halt_triggered == false.
        let routine_overdue = evaluate_survival_clock_inputs(
            SurvivalClockInputs {
                response_latencies: vec![mk_pair(5, 2), mk_pair(4, 35), mk_pair(3, 50)],
                open_signals: vec![(
                    2,
                    String::from("educacao"),
                    Some((now - chrono::Duration::days(5)).to_rfc3339()),
                )],
                ..SurvivalClockInputs::default()
            },
            now,
        );
        assert!(routine_overdue.tts_seconds > 0);
        assert!(!routine_overdue.halt_triggered);

        // 5. Wave 3A P1-3A2: vital (saude) sev-4 uses 6h (21_600s) domain TTS -> 12h TTR triggers halt
        let saude_sev4 = evaluate_survival_clock_inputs(
            SurvivalClockInputs {
                response_latencies: vec![
                    mk_pair(10, 1),
                    mk_pair(9, 1),
                    mk_pair(8, 1),
                    mk_pair(7, 1),
                    mk_pair(6, 1),
                ],
                open_signals: vec![(
                    4,
                    String::from("saude"),
                    Some((now + chrono::Duration::hours(12)).to_rfc3339()),
                )],
                ..SurvivalClockInputs::default()
            },
            now,
        );
        assert_eq!(saude_sev4.tts_seconds, 21_600);
        assert!(saude_sev4.halt_triggered);

        // 6. `CAP-47-5`: sla_nominal_fallback e alerta de subestimação por censura >= 50% + backlog antigo
        let censored_fallback = evaluate_survival_clock_inputs(
            SurvivalClockInputs {
                active_sla_days: vec![7],
                contested_or_unanswered_count: 5,
                total_responded_or_open_count: 10,
                corroborated_open_created_at: vec![(now - chrono::Duration::days(40)).to_rfc3339()],
                ..SurvivalClockInputs::default()
            },
            now,
        );
        assert_eq!(censored_fallback.ttr_source, "sla_nominal_fallback");
        assert_eq!(censored_fallback.ttr_seconds, Some(7 * 86_400));
        assert!(censored_fallback.ttr_censored_underestimate_warning);
    }

    #[test]
    fn verify_llm_output_blocks_unanchored_claims_empty_claims_and_free_text() {
        let mut valid_ref_ids = HashSet::new();
        valid_ref_ids.insert(String::from("DOSSIER:br-pe-recife"));
        let bundle = EvidenceBundle {
            territory_id: Some(String::from("br-pe-recife")),
            territory_label: String::from("Recife"),
            context_lines: vec![String::from("[DOSSIER:br-pe-recife] Recife ok")],
            valid_ref_ids,
            sources_consulted: Vec::new(),
            fde_summary: FdeSummary {
                true_count: 1,
                false_count: 0,
                neither_gaps: 0,
                both_conflicts: 0,
            },
            fde_conflicts: Vec::new(),
            archive_gaps: Vec::new(),
            site_scores: [Score::Present(850_000); 7],
            instrument: Instrument::Sealed([850_000; 7]),
            bounds: Bounds {
                lower_ppm: 500_000,
                upper_ppm: 850_000,
                capacity_ppm: DEFAULT_ACCEPT_PPM,
            },
            gov_channel_ok: true,
            tools_used: 1,
            max_tools: DEFAULT_MAX_TOOLS,
            evidence_hashes: Vec::new(),
            tts_seconds: 3600,
            ttr_seconds: Some(60),
            vital_halt_triggered: false,
            survival_clock: SurvivalClockAssessment {
                tts_seconds: 3600,
                ttr_seconds: Some(60),
                ..SurvivalClockAssessment::default()
            },
            epistemic_blind_spot: None,
            equivocation_certificates: Vec::new(),
            seal_error: None,
            regime: Regime::BufferedAction,
        };

        // 1. JSON with claims[0].source_refs == []
        let empty_refs_json = r#"{"answer":"Afirmação sem lastro.","claims":[{"text":"Sem fonte.","evidentiality":"official_record","source_refs":[]}]}"#;
        let (ans1, rep1) = verify_llm_output("Pergunta", empty_refs_json, 40, &bundle);
        assert_eq!(rep1.verdict, "unparsable");
        assert_eq!(rep1.unparsable_reason.as_deref(), Some("unverified_citation"));
        assert_eq!(rep1.unverified_citations_blocked, 1);
        assert!(!rep1.evidential_claims[0].verified);
        assert!(!ans1.contains("Afirmação sem lastro."));

        // 2. JSON with claims == [] and non-empty answer -> unverified_citation (precedes missing margin)
        let no_claims_json = r#"{"answer":"Resposta sem vetor de claims.","claims":[]}"#;
        let (ans2, rep2) = verify_llm_output("Pergunta", no_claims_json, 40, &bundle);
        assert_eq!(rep2.verdict, "unparsable");
        assert_eq!(rep2.unparsable_reason.as_deref(), Some("unverified_citation"));
        assert_eq!(rep2.unverified_citations_blocked, 1);
        assert!(!rep2.evidential_claims[0].verified);
        assert!(!ans2.contains("Resposta sem vetor de claims."));

        // 2b. JSON with empty answer + empty claims is blocked as skeleton
        let empty_ans_json = r#"{"answer":"   ","claims":[]}"#;
        let (_ans2b, rep2b) = verify_llm_output("Pergunta", empty_ans_json, 40, &bundle);
        assert_eq!(rep2b.verdict, "unparsable");
        assert_eq!(rep2b.unparsable_reason.as_deref(), Some("skeleton"));
        assert_eq!(rep2b.unverified_citations_blocked, 1);

        // 3. Free text outside JSON
        let (ans3, rep3) = verify_llm_output("Pergunta", "Texto livre inventado fora de JSON.", 40, &bundle);
        assert_eq!(rep3.verdict, "unparsable");
        assert_eq!(rep3.unverified_citations_blocked, 1);
        assert_eq!(rep3.evidential_claims[0].evidentiality, "unverified");
        assert!(!rep3.evidential_claims[0].verified);
        assert!(!ans3.contains("Texto livre inventado"));

        // 4. Valid grounded JSON passes, and LLM CANNOT overwrite archive_blind_spots / downside_asymmetry
        let grounded_json = r#"{
            "answer":"Recife possui dossiê ativo.",
            "claims":[{"text":"Dossiê oficial consultado.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}],
            "three_question_filter":{
                "falsifier":"Conferência presencial na UBS.",
                "downside_asymmetry":"Sem risco.",
                "archive_blind_spots":"Nenhuma lacuna."
            }
        }"#;
        let (ans4, rep4) = verify_llm_output("Pergunta", grounded_json, 40, &bundle);
        assert_eq!(ans4, "Recife possui dossiê ativo.");
        assert_eq!(rep4.unverified_citations_blocked, 0);
        assert!(rep4.evidential_claims[0].verified);
        assert_ne!(rep4.verdict, "unparsable");
        assert_eq!(rep4.three_question_filter.falsifier, "Conferência presencial na UBS.");
        assert_ne!(rep4.three_question_filter.downside_asymmetry, "Sem risco.");
        assert_ne!(rep4.three_question_filter.archive_blind_spots, "Nenhuma lacuna.");
    }

    #[tokio::test]
    async fn build_territory_evidence_bundle_uses_neither_for_unaudited_contracts_and_no_magic_250k() {
        let tmp = std::env::temp_dir().join(format!("capiba_harness_fde_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("capiba.db");
        let static_dir = tmp.join("static");
        capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        let existing_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM public_contracts", [], |r| r.get(0))
            .expect("cnt");
        assert!(existing_cnt >= 1);
        conn.execute(
            "UPDATE public_contracts SET initial_value_cents = 1_000_000, paid_value_cents = 500_000",
            [],
        )
        .expect("upd contracts");
        drop(conn);

        let store = capiba_store::sqlite_adapter::SqliteCivicStore::new(db_path.clone(), true);
        let mut bundle = build_territory_evidence_bundle(&store, Some("br-pe-recife"), None, None, None)
            .await
            .expect("bundle");

        // Unmeasured sites T1, T2, T4, T7 stay Score::Missing and Instrument is Incomplete
        assert_eq!(bundle.site_scores[0], Score::Missing);
        assert_eq!(bundle.site_scores[1], Score::Missing);
        assert_eq!(bundle.site_scores[3], Score::Missing);
        assert_eq!(bundle.site_scores[6], Score::Missing);
        assert!(matches!(bundle.instrument, Instrument::Incomplete(_)));

        // Real enrich_bundle_with_vector_lakehouse dynamically raises max_tools without duplicating widen notes
        let sync_rep = capiba_etl::sync_lakehouse(&db_path, &static_dir, None)
            .await
            .expect("sync_lakehouse");
        let lk = capiba_lakehouse::CapibaLakehouse::open_local(
            std::path::PathBuf::from(&sync_rep.lakehouse_dir),
        );
        let embedder = capiba_lakehouse::vector::DeterministicHashEmbedder::default();
        let initial_max_tools = bundle.max_tools;
        let widen_before = bundle
            .context_lines
            .iter()
            .filter(|l| l.starts_with("[SYS:epistemic-widen]"))
            .count();
        enrich_bundle_with_vector_lakehouse(&mut bundle, "Recife", &lk.vector, &embedder).await;
        assert!(
            bundle.max_tools > initial_max_tools,
            "enrich_bundle_with_vector_lakehouse must expand max_tools beyond {initial_max_tools}, got {}",
            bundle.max_tools
        );
        let widen_after = bundle
            .context_lines
            .iter()
            .filter(|l| l.starts_with("[SYS:epistemic-widen]"))
            .count();
        assert_eq!(widen_after, widen_before, "re-seal after vector enrichment must not duplicate widen notes");

        let (_a, rep_budget) = verify_llm_output(
            "Pergunta",
            r#"{"answer":"Recife consultado.","claims":[{"text":"Dossiê oficial.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}]}"#,
            30,
            &bundle,
        );
        assert_ne!(
            rep_budget.unparsable_reason.as_deref(),
            Some("budget_exceeded")
        );

        let contract_refs: Vec<&EvidenceSourceRef> = bundle
            .sources_consulted
            .iter()
            .filter(|s| s.ref_id.starts_with("CONTRACT:"))
            .collect();
        assert!(!contract_refs.is_empty());
        assert!(
            contract_refs.iter().all(|s| s.fde == "neither"),
            "unaudited contracts without S3* must be FdeState::Neither, got {contract_refs:?}"
        );
        assert!(bundle.fde_summary.neither_gaps >= contract_refs.len());

        // Wave 4A: build_deterministic_fallback_report preserva lastro e seal_evidence_bundle não alarga bounds
        let present_scores: Vec<i64> = bundle
            .site_scores
            .iter()
            .filter_map(|s| match s {
                Score::Present(v) => Some(*v),
                Score::Missing => None,
            })
            .collect();
        if let (Some(&min_s), Some(&max_s)) = (present_scores.iter().min(), present_scores.iter().max()) {
            assert_eq!(bundle.bounds.lower_ppm, min_s);
            assert_eq!(bundle.bounds.upper_ppm, max_s.max(min_s));
        }
        let (fb_answer, fb_report) = build_deterministic_fallback_report(
            "Pergunta fallback",
            &bundle,
            "Provedor LLM externo indisponível.",
        );
        assert!(fb_answer.contains("Provedor LLM externo indisponível."));
        assert_eq!(fb_report.unverified_citations_blocked, 0);
        assert_eq!(fb_report.fde_summary.true_count, bundle.fde_summary.true_count);

        // CAP-50-1: deduplicação de ecos (delta K_j = 0) e apêndice determinístico para omissão FDE=both
        let mut conflict_bundle = bundle.clone();
        conflict_bundle.valid_ref_ids.insert(String::from("CONFLICT:qsa-1"));
        conflict_bundle.sources_consulted.push(EvidenceSourceRef {
            ref_id: String::from("CONFLICT:qsa-1"),
            label: String::from("Alerta QSA conflitante"),
            fde: String::from("both"),
            sha256: None,
        });
        conflict_bundle.fde_conflicts = vec![String::from("Sócios em comum detectados no QSA.")];
        let echo_and_omit_json = r#"{
            "answer":"Dossiê consultado sem mencionar o conflito societário.",
            "claims":[
                {"text":"Dossiê oficial válido.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife","DOSSIER:br-pe-recife"]},
                {"text":"Repetição do mesmo ref_id em segundo claim.","evidentiality":"official_record","source_refs":["DOSSIER:br-pe-recife"]}
            ]
        }"#;
        let (ans_omit, rep_omit) = verify_llm_output("Pergunta", echo_and_omit_json, 25, &conflict_bundle);
        assert_eq!(rep_omit.unverified_citations_blocked, 0);
        assert_eq!(rep_omit.evidential_claims[0].source_refs.len(), 1);
        assert_eq!(rep_omit.distinct_verified_refs_count, 1);
        assert_eq!(rep_omit.echo_claims_count, 1);
        assert!(rep_omit.fde_conflict_omission_appended);
        assert!(ans_omit.contains("Conflitos FDE=both omitidos na síntese"));
        assert!(ans_omit.contains("Sócios em comum detectados no QSA."));

        // CAP-48-5 / P1-4C2: enrich_bundle_with_gold_diagnostics injeta contexto lateral sem mutar scores
        // e NÃO vaza `bunching_alert` nacional para município abaixo de BUNCHING_MIN_QUORUM (20).
        let before_sites = conflict_bundle.site_scores;
        let before_conflicts_len = conflict_bundle.fde_conflicts.len();
        let mut fake_diag = capiba_lakehouse::diagnostics::build_gold_diagnostics_report(
            &[],
            "2026-12",
            50_000,
            &[],
        );
        fake_diag.threshold_bunching.bunching_alert = true;
        enrich_bundle_with_gold_diagnostics(&mut conflict_bundle, &fake_diag);
        assert_eq!(conflict_bundle.site_scores, before_sites);
        assert_eq!(
            conflict_bundle.fde_conflicts.len(),
            before_conflicts_len,
            "national bunching_alert must not leak into municipal scope without local quorum"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn canonical_refs_dedup_aliases_and_enforce_evidentiality_ceiling() {
        assert_eq!(canonical_evidence_ref_id("VEC:CTR:c-10"), "CONTRACT:c-10");
        assert_eq!(canonical_evidence_ref_id("CTR:c-10"), "CONTRACT:c-10");
        assert_eq!(canonical_evidence_ref_id("CONTRACT:c-10"), "CONTRACT:c-10");
        assert_eq!(canonical_evidence_ref_id("VEC:PROV:br-pe-recife:siconfi"), "PROV:siconfi");
        assert_eq!(canonical_evidence_ref_id("PROV:br-pe-recife:siconfi"), "PROV:siconfi");

        let mut bundle = EvidenceBundle {
            territory_id: Some(String::from("br-pe-recife")),
            territory_label: String::from("Recife"),
            context_lines: Vec::new(),
            valid_ref_ids: [
                "CONTRACT:c-10",
                "VEC:CTR:c-10",
                "SIG:CAP-001",
                "DOSSIER:br-pe-recife",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            sources_consulted: vec![
                EvidenceSourceRef {
                    ref_id: String::from("CONTRACT:c-10"),
                    label: String::from("Contrato c-10"),
                    fde: String::from("both"),
                    sha256: None,
                },
                EvidenceSourceRef {
                    ref_id: String::from("VEC:CTR:c-10"),
                    label: String::from("Vetor c-10"),
                    fde: String::from("both"),
                    sha256: None,
                },
                EvidenceSourceRef {
                    ref_id: String::from("SIG:CAP-001"),
                    label: String::from("Sinal não corroborado"),
                    fde: String::from("neither"),
                    sha256: None,
                },
                EvidenceSourceRef {
                    ref_id: String::from("DOSSIER:br-pe-recife"),
                    label: String::from("Dossiê Recife"),
                    fde: String::from("true"),
                    sha256: None,
                },
            ],
            fde_summary: FdeSummary {
                true_count: 1,
                false_count: 0,
                neither_gaps: 1,
                both_conflicts: 1,
            },
            fde_conflicts: vec![String::from("Conflito em c-10")],
            archive_gaps: Vec::new(),
            site_scores: [
                Score::Missing,
                Score::Missing,
                Score::Present(800_000),
                Score::Missing,
                Score::Present(800_000),
                Score::Present(800_000),
                Score::Missing,
            ],
            instrument: Instrument::Incomplete(GuardSite::T1Framing),
            bounds: Bounds {
                lower_ppm: 800_000,
                upper_ppm: 800_000,
                capacity_ppm: DEFAULT_ACCEPT_PPM,
            },
            gov_channel_ok: true,
            tools_used: 2,
            max_tools: DEFAULT_MAX_TOOLS,
            evidence_hashes: Vec::new(),
            tts_seconds: 100,
            ttr_seconds: Some(20),
            vital_halt_triggered: false,
            survival_clock: SurvivalClockAssessment {
                tts_seconds: 100,
                ttr_seconds: Some(20),
                ..SurvivalClockAssessment::default()
            },
            epistemic_blind_spot: None,
            equivocation_certificates: Vec::new(),
            seal_error: None,
            regime: Regime::Quarantine(GuardSite::T1Framing),
        };
        seal_evidence_bundle(&mut bundle, false);

        let llm_json = r#"{
            "answer":"Contrato em conflito e sinal comunitário analisados.",
            "claims":[
                {"text":"Contrato c-10 pago vs campo.","evidentiality":"official_record","source_refs":["CONTRACT:c-10"]},
                {"text":"Mesmo contrato via índice vetorial.","evidentiality":"official_record","source_refs":["VEC:CTR:c-10"]},
                {"text":"Sinal cidadão rotulado incorretamente como registro oficial.","evidentiality":"official_record","source_refs":["SIG:CAP-001"]},
                {"text":"Lacuna preservada.","evidentiality":"archive_gap","source_refs":["SIG:CAP-001"]}
            ]
        }"#;
        let (_ans, rep) = verify_llm_output("Pergunta", llm_json, 15, &bundle);
        assert_eq!(rep.distinct_verified_refs_count, 2, "CONTRACT:c-10 == VEC:CTR:c-10");
        assert_eq!(rep.echo_claims_count, 2, "VEC:CTR:c-10 and duplicate SIG:CAP-001 are echoes");
        assert_eq!(rep.evidential_claims[0].evidentiality, "contested_both");
        assert_eq!(rep.evidential_claims[2].evidentiality, "community_signal");
        assert_eq!(rep.evidential_claims[3].evidentiality, "archive_gap");
        assert!(!rep.fde_conflict_omission_appended);

        // `web_external` must be blocked as unverified!
        let bad_web_json = r#"{
            "answer":"Fonte externa.",
            "claims":[{"text":"Web externa","evidentiality":"web_external","source_refs":["DOSSIER:br-pe-recife"]}]
        }"#;
        let (_ans_w, rep_w) = verify_llm_output("Pergunta", bad_web_json, 10, &bundle);
        assert_eq!(rep_w.unverified_citations_blocked, 1);
        assert!(!rep_w.evidential_claims[0].verified);

        // DEC-147 S1: `spot_check_reconstructed_ex_post = true` isolado NÃO injeta DIAG:s3star;
        // `cross_unit_domain_watches` ou `spot_check_low_sample_warning` injetam corretamente.
        let mut s1_bundle = bundle.clone();
        s1_bundle.valid_ref_ids.remove("DIAG:s3star");
        let mut diag_ex_post = capiba_lakehouse::diagnostics::build_gold_diagnostics_report(
            &[],
            "2026-12",
            50_000,
            &[],
        );
        diag_ex_post.s3star_brier = Some(capiba_lakehouse::diagnostics::MurphyBrierReport {
            sample_n: 10,
            bins_n: 2,
            base_rate_ppm: 200_000,
            brier_ppm: 100_000,
            reliability_ppm: 0,
            resolution_ppm: 100_000,
            uncertainty_ppm: 160_000,
            rounding_residual_ppm: 0,
            low_sample_warning: false,
            binary_alert_regime: true,
            positive_n: 2,
            spot_check_n: 10,
            targeted_n: 0,
            verification_bias_warning: false,
            lookahead_excluded_n: 0,
            beats_climatology: true,
            spot_check_brier_ppm: Some(100_000),
            spot_check_positive_n: 2,
            spot_check_low_sample_warning: false,
            spot_check_zero_event_upper_ppm: None,
            spot_check_reconstructed_ex_post: true,
            excluded_share_ppm: 0,
            brier_manski_lower_ppm: 100_000,
            brier_manski_upper_ppm: 100_000,
            support_censoring_warning: false,
        });
        enrich_bundle_with_gold_diagnostics(&mut s1_bundle, &diag_ex_post);
        assert!(
            !s1_bundle.valid_ref_ids.contains("DIAG:s3star"),
            "S1: spot_check_reconstructed_ex_post alone must not inject DIAG:s3star"
        );

        let mut diag_watch = diag_ex_post;
        diag_watch
            .cross_unit_domain_watches
            .push(capiba_lakehouse::diagnostics::CrossUnitDomainWatch {
                territory_id: String::from("br-pe-recife"),
                uf: String::from("PE"),
                contractor_cnpj: String::from("12345678000199"),
                policy_domain_code: String::from("saude"),
                fiscal_year: 2026,
                distinct_authority_units_n: 3,
                below_threshold_contracts_n: 3,
                cumulative_value_cents: 60_000_000,
                silence_threshold_cents: 50_000_000,
                excess_over_threshold_cents: 10_000_000,
                contract_ids: vec![String::from("c1"), String::from("c2"), String::from("c3")],
            });
        enrich_bundle_with_gold_diagnostics(&mut s1_bundle, &diag_watch);
        assert!(s1_bundle.valid_ref_ids.contains("DIAG:s3star"));
    }

    #[test]
    fn wave7b_cognitive_budget_and_lateral_perimeter_theta_work_without_mutating_triad() {
        let mut bundle = EvidenceBundle {
            territory_id: Some(String::from("br-pe-recife")),
            territory_label: String::from("Recife"),
            context_lines: Vec::new(),
            valid_ref_ids: HashSet::from([String::from("PROV:test")]),
            sources_consulted: vec![EvidenceSourceRef {
                ref_id: String::from("PROV:test"),
                label: String::from("Fonte de teste"),
                fde: String::from("true"),
                sha256: None,
            }],
            fde_summary: FdeSummary {
                true_count: 1,
                false_count: 0,
                neither_gaps: 0,
                both_conflicts: 0,
            },
            fde_conflicts: Vec::new(),
            archive_gaps: Vec::new(),
            site_scores: [
                Score::Present(700_000),
                Score::Present(720_000),
                Score::Present(740_000),
                Score::Present(750_000),
                Score::Present(760_000),
                Score::Present(780_000),
                Score::Present(790_000),
            ],
            instrument: Instrument::Sealed([
                700_000, 720_000, 740_000, 750_000, 760_000, 780_000, 790_000,
            ]),
            bounds: Bounds {
                lower_ppm: 700_000,
                upper_ppm: 790_000,
                capacity_ppm: DEFAULT_ACCEPT_PPM,
            },
            gov_channel_ok: true,
            tools_used: 1,
            max_tools: DEFAULT_MAX_TOOLS,
            evidence_hashes: Vec::new(),
            tts_seconds: 100,
            ttr_seconds: Some(10),
            vital_halt_triggered: false,
            survival_clock: SurvivalClockAssessment::default(),
            epistemic_blind_spot: None,
            equivocation_certificates: Vec::new(),
            seal_error: None,
            regime: Regime::BufferedAction,
        };
        let baseline_scores = bundle.site_scores;

        // 1. Proxy UF jamais atribui degradação perimetral local ao município; apenas registra lacuna de telemetria
        let mut proxy_bundle = bundle.clone();
        enrich_bundle_with_perimeter_theta(
            &mut proxy_bundle,
            Some(300_000),
            Some("uf_sanitation_proxy_as_of_2023"),
        );
        assert_eq!(proxy_bundle.site_scores, baseline_scores);
        assert!(proxy_bundle.valid_ref_ids.contains("DIAG:theta_basin"));
        assert!(proxy_bundle.archive_gaps.iter().any(|g| g.contains("uf_sanitation_proxy_as_of_2023") && g.contains("sem atribuir déficit estadual ao município")));
        assert!(!proxy_bundle.archive_gaps.iter().any(|g| g.contains("Degradação ambiental/perimetral direta")));

        // 2. Telemetria ambiental direta abaixo de 500_000 ppm emite aviso perimetral sem mutar site_scores
        enrich_bundle_with_perimeter_theta(
            &mut bundle,
            Some(420_000),
            Some("direct_environmental"),
        );
        assert_eq!(bundle.site_scores, baseline_scores);
        assert!(bundle.archive_gaps.iter().any(|g| g.contains("Degradação ambiental/perimetral direta") && g.contains("420000")));

        // 3. Orçamento cognitivo (> 250 palavras -> cognitive_budget_exceeded = true; resposta concisa -> false)
        let short_json = serde_json::json!({
            "answer": "Síntese curta com lastro oficial.",
            "claims": [{"text": "Fato verificado.", "evidentiality": "official_record", "source_refs": ["PROV:test"]}],
            "three_question_filter": {
                "falsifier": "Auditável",
                "downside_asymmetry": "Irreversível",
                "archive_blind_spots": "Nenhuma"
            },
            "reversible_options": ["Verificar fonte"]
        })
        .to_string();
        let (_, rep_short) = verify_llm_output("Resumo?", &short_json, 5, &bundle);
        assert!(rep_short.answer_word_count <= 250);
        assert!(!rep_short.cognitive_budget_exceeded);

        let long_words = vec!["palavra"; 260].join(" ");
        let long_json = serde_json::json!({
            "answer": long_words,
            "claims": [{"text": "Fato longo.", "evidentiality": "official_record", "source_refs": ["PROV:test"]}],
            "three_question_filter": {
                "falsifier": "Auditável",
                "downside_asymmetry": "Irreversível",
                "archive_blind_spots": "Nenhuma"
            },
            "reversible_options": ["Verificar fonte"]
        })
        .to_string();
        let (_, rep_long) = verify_llm_output("Resumo?", &long_json, 5, &bundle);
        assert!(rep_long.answer_word_count > 250);
        assert!(rep_long.cognitive_budget_exceeded);
    }

    #[test]
    fn verify_llm_output_clamps_unverified_lead_from_official_record_to_archive_gap() {
        let mut bundle = EvidenceBundle {
            territory_id: Some(String::from("br-pe-recife")),
            territory_label: String::from("Recife"),
            context_lines: vec![String::from("[VEC:DOC:lead-1] Pista preliminar sem auditoria")],
            valid_ref_ids: HashSet::from([String::from("VEC:DOC:lead-1")]),
            sources_consulted: vec![EvidenceSourceRef {
                ref_id: String::from("VEC:DOC:lead-1"),
                label: String::from("pista_sem_auditoria"),
                fde: String::from(FdeState::Neither.as_str()),
                sha256: Some(String::from("abcd")),
            }],
            fde_summary: FdeSummary {
                true_count: 0,
                false_count: 0,
                neither_gaps: 1,
                both_conflicts: 0,
            },
            fde_conflicts: Vec::new(),
            archive_gaps: Vec::new(),
            site_scores: [
                Score::Missing,
                Score::Missing,
                Score::Present(800_000),
                Score::Missing,
                Score::Present(800_000),
                Score::Present(800_000),
                Score::Missing,
            ],
            instrument: Instrument::Incomplete(GuardSite::T1Framing),
            bounds: Bounds {
                lower_ppm: 800_000,
                upper_ppm: 800_000,
                capacity_ppm: DEFAULT_ACCEPT_PPM,
            },
            gov_channel_ok: true,
            tools_used: 1,
            max_tools: DEFAULT_MAX_TOOLS,
            evidence_hashes: Vec::new(),
            tts_seconds: 100,
            ttr_seconds: Some(20),
            vital_halt_triggered: false,
            survival_clock: SurvivalClockAssessment {
                tts_seconds: 100,
                ttr_seconds: Some(20),
                ..SurvivalClockAssessment::default()
            },
            epistemic_blind_spot: None,
            equivocation_certificates: Vec::new(),
            seal_error: None,
            regime: Regime::Quarantine(GuardSite::T1Framing),
        };
        seal_evidence_bundle(&mut bundle, false);

        let llm_json = serde_json::json!({
            "answer": "Há pista preliminar registrada para verificação em campo.",
            "claims": [{
                "text": "Pista citada incorretamente como registro oficial.",
                "evidentiality": "official_record",
                "source_refs": ["VEC:DOC:lead-1"]
            }]
        })
        .to_string();
        let (_ans, rep) = verify_llm_output("Pergunta", &llm_json, 10, &bundle);
        assert_eq!(rep.evidential_claims[0].evidentiality, "archive_gap");
    }
}

/// Normaliza IDs de referência para deduplicação canônica sem alterar o valor exibido em `claim.source_refs`.
pub fn canonical_evidence_ref_id(ref_id: &str) -> String {
    let trimmed = ref_id.trim();
    let core = trimmed.strip_prefix("VEC:").unwrap_or(trimmed);
    if let Some(rest) = core.strip_prefix("CTR:") {
        return format!("CONTRACT:{rest}");
    }
    if let Some(rest) = core.strip_prefix("PROV:")
        && let Some((_tid, src)) = rest.split_once(':')
    {
        return format!("PROV:{src}");
    }
    core.to_owned()
}
