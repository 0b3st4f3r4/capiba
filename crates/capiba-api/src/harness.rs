#![forbid(unsafe_code)]

//! Harness Estocológico de IA do Capiba (`stochology-v1`).
//!
//! Integra o núcleo determinístico [`capiba_core::harness`] (`step`, `accept`, `diagnose`,
//! `FdeState` e os 7 sítios de guarda `T1`–`T7`) com consultas somente-leitura ao banco SQLite
//! (`capiba-store`), verificação estrita de citações pós-geração e recibo SHA-256 verificável.

use std::collections::HashSet;

use capiba_core::harness::{
    Bounds, Budget, ControlTape, FdeState, Filter1Claim, GuardSite, HARNESS_SCALE, HaltCause,
    Instrument, LocalConsistency, Regime, Score, SealedState, SealedTranscript, Thresholds,
    Verdict, accept, axial_readings_from_sites, compute_harness_receipt_hash, diagnose, step,
};
use capiba_core::privacy::OFFICIAL_REDIRECT_MESSAGE;
use capiba_core::sha256::sha256_hex;
use capiba_store::capital_repo::{
    evaluate_qsa_risk_alerts, get_silent_high_value_audit_queue_scoped,
    list_contracts_with_audit_scoped,
};
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::reputation_repo::get_reputation_rankings_scoped;
use capiba_store::territory_repo::{get_territory_dossier, get_territory_provenance};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const DEFAULT_ACCEPT_PPM: i64 = 400_000;
const DEFAULT_BAND_WIDTH_PPM: i64 = 150_000;
const DEFAULT_BUDGET_MS: i64 = 30_000;
const DEFAULT_MAX_TOOLS: u8 = 6;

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
    pub evidence_hashes: Vec<String>,
    pub regime: Regime,
}

fn ppm_to_pct(ppm: i64) -> f64 {
    ((ppm as f64) / 10_000.0 * 10.0).round() / 10.0
}

fn resolve_target_territory(
    conn: &Connection,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
    city_name: Option<&str>,
    uf: Option<&str>,
) -> Option<String> {
    for candidate in [territory_id, municipality_id].into_iter().flatten() {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM territories WHERE id = ?1)",
                    [trimmed],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if exists {
                return Some(trimmed.to_owned());
            }
        }
    }

    if let Some(city) = city_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uf_str) = uf.map(str::trim).filter(|s| !s.is_empty()) {
            let uf_upper = uf_str.to_ascii_uppercase();
            let slug_prefix = format!("br-{}-", uf_str.to_ascii_lowercase());
            let found: Option<String> = conn
                .query_row(
                    "SELECT id FROM territories
                     WHERE level = 'municipality'
                       AND lower(name) = lower(?1)
                       AND (id LIKE ?2 || '%' OR upper(coalesce(json_extract(metadata_json, '$.uf'), '')) = ?3)
                     LIMIT 1",
                    rusqlite::params![city, slug_prefix, uf_upper],
                    |r| r.get(0),
                )
                .ok();
            if found.is_some() {
                return found;
            }
        }
        let found: Option<String> = conn
            .query_row(
                "SELECT id FROM territories WHERE level = 'municipality' AND lower(name) = lower(?1) LIMIT 1",
                [city],
                |r| r.get(0),
            )
            .ok();
        if found.is_some() {
            return found;
        }
    }

    None
}

/// Constrói o pacote de evidências somente-leitura do SQLite (`capiba-store`)
/// aplicando o Filtro I paraconsistente (`FdeState`) e o operador `step`.
pub fn build_territory_evidence_bundle(
    conn: &Connection,
    territory_id: Option<&str>,
    municipality_id: Option<&str>,
    city_name: Option<&str>,
    uf: Option<&str>,
) -> StoreResult<EvidenceBundle> {
    let resolved_id = resolve_target_territory(conn, territory_id, municipality_id, city_name, uf);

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

    let t1_score = 950_000i64;
    let mut t2_score = 650_000i64;
    let mut t3_score = 600_000i64;
    let mut t4_score = 800_000i64;
    let mut t5_score = 800_000i64;
    let mut t6_score = 850_000i64;
    let mut t7_score = 700_000i64;
    let mut incomplete_site: Option<GuardSite> = None;
    let mut gov_channel_ok = true;
    let mut territory_label = city_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Brasil (visão geral)")
        .to_owned();

    if let Some(ref tid) = resolved_id {
        // 1. Dossiê territorial (Censo IBGE, equipamentos, autoridades, sinais)
        if let Ok(dossier) = get_territory_dossier(conn, tid) {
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
                "[{ref_id}] Território={} (nível={}, IBGE={}): equipamentos={}, autoridades={}, sinais={}, indicadores=[{}]",
                dossier.territory.name,
                dossier.territory.level,
                dossier.territory.ibge_code.as_deref().unwrap_or("—"),
                dossier.facilities.len(),
                dossier.authorities.len(),
                dossier.signals.len(),
                ind_summary.join("; ")
            ));

            let dispatchable_auths = dossier
                .authorities
                .iter()
                .filter(|a| a.can_receive_direct_dispatch)
                .count();
            if dispatchable_auths == 0 {
                t7_score = 500_000;
            } else {
                t7_score = 850_000;
            }

            if !dossier.signals.is_empty() {
                t2_score = 850_000;
                for sig in dossier.signals.iter().take(5) {
                    let sref = format!("SIG:{}", sig.protocol_code);
                    valid_ref_ids.insert(sref.clone());
                    sources_consulted.push(EvidenceSourceRef {
                        ref_id: sref.clone(),
                        label: format!("Sinal comunitário {}", sig.protocol_code),
                        fde: String::from(FdeState::True.as_str()),
                        sha256: None,
                    });
                    fde_summary.true_count += 1;
                    context_lines.push(format!(
                        "[{sref}] tier={}, estágio={}, corroborações={}c/{}osc: {}",
                        sig.trust_tier,
                        sig.current_escalation_stage,
                        sig.citizen_corroborations,
                        sig.org_corroborations,
                        sig.summary
                    ));
                }
            } else {
                t2_score = 600_000;
            }
        }

        // 2. Proveniência oficial dos 6 eixos (Filter I: True / False / Neither)
        if let Ok(prov) = get_territory_provenance(conn, tid) {
            tools_used = tools_used.saturating_add(1);
            if prov.total_sources > 0 {
                let ratio_ppm = ((prov.ingested_sources as i64) * HARNESS_SCALE)
                    / (prov.total_sources as i64);
                t3_score = ratio_ppm.clamp(100_000, 980_000);
                if prov.ingested_sources == 0 && prov.pending_connectors > 0 {
                    incomplete_site = Some(GuardSite::T3ArchiveOmission);
                }
            }
            if prov.entity_omissions_verified > 0 {
                t7_score = t7_score.min(300_000);
                gov_channel_ok = false;
            }

            for src in prov.sources.iter().take(12) {
                let pref = format!("PROV:{}", src.source_code);
                let fde = match src.status.as_str() {
                    "ingested" => {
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
        if let Ok(contracts) = list_contracts_with_audit_scoped(conn, None, None, None, Some(tid), false)
        {
            tools_used = tools_used.saturating_add(1);
            for c in contracts.iter().take(6) {
                let cref = format!("CONTRACT:{}", c.contract_number);
                let paper_claim = Filter1Claim::new(
                    FdeState::True,
                    LocalConsistency::Consistent,
                    Some(c.paid_ratio_ppm.clamp(0, HARNESS_SCALE)),
                );
                let merged = if c.capital_divergence_alert {
                    let field_claim = Filter1Claim::new(
                        FdeState::False,
                        LocalConsistency::Consistent,
                        Some(250_000),
                    );
                    paper_claim.merge_claim(field_claim)
                } else {
                    paper_claim
                };

                if merged.fde == FdeState::Both {
                    fde_summary.both_conflicts += 1;
                    t6_score = t6_score.min(300_000);
                    fde_conflicts.push(format!(
                        "Conflito pago x campo no contrato {} ({}): {}",
                        c.contract_number,
                        c.contractor_name,
                        c.divergence_reasons.join("; ")
                    ));
                } else {
                    fde_summary.true_count += 1;
                }

                valid_ref_ids.insert(cref.clone());
                sources_consulted.push(EvidenceSourceRef {
                    ref_id: cref.clone(),
                    label: format!("Contrato {} ({})", c.contract_number, c.contractor_name),
                    fde: String::from(merged.fde.as_str()),
                    sha256: None,
                });
                context_lines.push(format!(
                    "[{cref}] contratada={}, total_brl={:.2}, pago_pct={:.1}%, fde={}, divergência={}, obs={}",
                    c.contractor_name,
                    c.total_value_brl,
                    c.paid_pct,
                    merged.fde.as_str(),
                    c.capital_divergence_alert,
                    c.observability_label
                ));
            }
        }

        // 4. Fila proativa Sistema 3* (silêncio de alto valor)
        if let Ok(silent) = get_silent_high_value_audit_queue_scoped(conn, None, Some(tid), 5)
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
            t2_score = t2_score.min(550_000);
        }

        // 5. Alertas QSA (Receita Federal)
        if let Ok(qsa_alerts) = evaluate_qsa_risk_alerts(conn, Some(tid))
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
            t6_score = t6_score.min(350_000);
            for a in qsa_alerts.iter().take(3) {
                fde_conflicts.push(format!("Alerta QSA ({}): {}", a.alert_kind, a.detail));
            }
            context_lines.push(format!(
                "[{qref}] {} alerta(s) societário(s) QSA detectado(s).",
                qsa_alerts.len()
            ));
        }

        // 6. Reputação 4D Anti-Sombra do território
        if let Ok(reps) = get_reputation_rankings_scoped(conn, "territory", None, Some(tid), 10, None)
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
            if item.reputation.shadow_masking_risk {
                t4_score = t4_score.min(420_000);
            }
            if item.reputation.rapid_degradation_alert {
                t5_score = t5_score.min(350_000);
            }
            if let Some(ref oi) = item.official_outcome_index {
                if oi.entity_omissions_verified > 0 {
                    t7_score = t7_score.min(300_000);
                }
                context_lines.push(format!(
                    "[{rref}] reputação={}, piso_leontief={:?}%, zona_sombra={}, queda_rápida={}, resultado_oficial={:?}% ({})",
                    item.reputation.verdict_label,
                    item.reputation.leontief_floor_pct,
                    item.reputation.shadow_masking_risk,
                    item.reputation.rapid_degradation_alert,
                    oi.final_score_pct,
                    oi.verdict_label
                ));
            }
        }
    } else {
        t3_score = 500_000;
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

    let site_scores = [
        Score::Present(t1_score),
        Score::Present(t2_score),
        Score::Present(t3_score),
        Score::Present(t4_score),
        Score::Present(t5_score),
        Score::Present(t6_score),
        Score::Present(t7_score),
    ];

    let instrument = if let Some(site) = incomplete_site {
        Instrument::Incomplete(site)
    } else {
        Instrument::Sealed([
            t1_score, t2_score, t3_score, t4_score, t5_score, t6_score, t7_score,
        ])
    };

    let min_site_score = [t1_score, t2_score, t3_score, t4_score, t5_score, t6_score, t7_score]
        .into_iter()
        .min()
        .unwrap_or(500_000);
    let max_site_score = [t1_score, t2_score, t3_score, t4_score, t5_score, t6_score, t7_score]
        .into_iter()
        .max()
        .unwrap_or(850_000);
    let bounds = Bounds {
        lower_ppm: min_site_score,
        upper_ppm: max_site_score.max(min_site_score),
        capacity_ppm: DEFAULT_ACCEPT_PPM,
    };

    let thresholds = Thresholds {
        accept_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
    };
    let sealed_state = SealedState::seal(
        ControlTape::Attested,
        bounds,
        instrument,
        thresholds,
        1_000,
        200,
        gov_channel_ok,
    )
    .unwrap_or_else(|_| {
        SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 500_000,
                upper_ppm: 800_000,
                capacity_ppm: 400_000,
            },
            Instrument::Sealed([600_000; 7]),
            thresholds,
            1_000,
            200,
            true,
        )
        .expect("fallback sealed state")
    });
    let regime = step(&sealed_state);

    Ok(EvidenceBundle {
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
        bounds,
        gov_channel_ok,
        tools_used,
        evidence_hashes,
        regime,
    })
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
         {{\"answer\":\"...\",\"claims\":[{{\"text\":\"...\",\"evidentiality\":\"official_record|community_signal|contested_both|archive_gap|deduction\",\"source_refs\":[\"REF_ID\"]}}],\"three_question_filter\":{{\"falsifier\":\"...\",\"downside_asymmetry\":\"...\",\"archive_blind_spots\":\"...\"}},\"reversible_options\":[\"...\"]}}\n\n\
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
    #[serde(default)]
    downside_asymmetry: String,
    #[serde(default)]
    archive_blind_spots: String,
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
        String::from(
            "Se esta síntese falhar, o risco recai sobre moradores/usuários do serviço público local, nunca sobre o modelo.",
        )
    } else {
        format!(
            "Conflitos ativos ({}) indicam assimetria: erro de omissão prejudica diretamente a população atendida.",
            bundle.fde_conflicts.len()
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

/// Verifica a saída da DeepSeek contra o pacote de evidências real, executa `accept` + `diagnose`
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
        for c in structured.claims {
            let mut verified = true;
            let mut kept_refs = Vec::new();
            for r in c.source_refs {
                let r_trim = r.trim().to_owned();
                if r_trim.is_empty() {
                    continue;
                }
                if bundle.valid_ref_ids.contains(&r_trim) {
                    kept_refs.push(r_trim);
                } else {
                    verified = false;
                    unverified_citations_blocked += 1;
                }
            }
            let evid = match c.evidentiality.as_deref() {
                Some(
                    "official_record"
                    | "community_signal"
                    | "contested_both"
                    | "archive_gap"
                    | "deduction"
                    | "web_external",
                ) => c.evidentiality.unwrap_or_else(|| String::from("deduction")),
                _ => String::from("deduction"),
            };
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

        if let Some(f) = structured.three_question_filter {
            if !f.falsifier.trim().is_empty() {
                filter.falsifier = f.falsifier.trim().to_owned();
            }
            if !f.downside_asymmetry.trim().is_empty() {
                filter.downside_asymmetry = f.downside_asymmetry.trim().to_owned();
            }
            if !f.archive_blind_spots.trim().is_empty() {
                filter.archive_blind_spots = f.archive_blind_spots.trim().to_owned();
            }
        }
        reversible_options = structured
            .reversible_options
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .take(4)
            .collect();
        structured.answer.trim().to_owned()
    } else {
        // Compatibilidade com respostas em texto livre sem citações inventadas
        let cleaned = raw_output.trim().to_owned();
        if !cleaned.is_empty() {
            evidential_claims.push(EvidentialClaim {
                text: cleaned.clone(),
                evidentiality: String::from("deduction"),
                source_refs: Vec::new(),
                verified: true,
            });
        }
        cleaned
    };

    let thresholds = Thresholds {
        accept_ppm: DEFAULT_ACCEPT_PPM,
        band_width_ppm: DEFAULT_BAND_WIDTH_PPM,
    };
    let budget = Budget {
        limit_ms: DEFAULT_BUDGET_MS,
        elapsed_ms: elapsed_ms.max(0),
        max_tools: DEFAULT_MAX_TOOLS,
        used_tools: bundle.tools_used,
    };
    let readings = axial_readings_from_sites(bundle.site_scores);
    let skeleton_ok = !answer_text.is_empty();

    let verdict = SealedTranscript::seal(
        ControlTape::Attested,
        budget,
        readings,
        thresholds,
        skeleton_ok,
        unverified_citations_blocked,
    )
    .map(|tx| accept(&tx))
    .unwrap_or(Verdict::Unparsable(
        capiba_core::harness::UnparsableReason::Skeleton,
    ));

    let diag = diagnose(bundle.regime, verdict);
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

    let final_answer = if unverified_citations_blocked > 0 {
        format!(
            "[Verificador Estocológico: {unverified_citations_blocked} citação(ões) não encontrada(s) no arquivo oficial foram bloqueadas e o turno entrou em quarentena (`unverified_citation`).]\n\n{answer_text}"
        )
    } else {
        answer_text
    };

    let report = HarnessReport {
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
        receipt_sha256,
    };

    (final_answer, report)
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
        receipt_sha256,
    };

    (String::from(OFFICIAL_REDIRECT_MESSAGE), report)
}
