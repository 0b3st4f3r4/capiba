//! Post-generation LLM verification, deterministic fallback, algedonic redirect, and canonical
//! evidence ref normalization.

use std::collections::HashSet;

use capiba_core::harness::{
    Budget, ControlTape, FdeState, GuardSite, HaltCause, HarnessError, Regime, SealedTranscript,
    Thresholds, UnparsableReason, Verdict, accept, axial_readings_from_sites,
    compute_harness_receipt_hash, observe_turn,
};
use capiba_core::privacy::OFFICIAL_REDIRECT_MESSAGE;
use capiba_core::sha256::sha256_hex;
use serde::Deserialize;
use serde_json::Value;

use super::filter::ppm_to_pct;
use super::{
    DEFAULT_ACCEPT_PPM, DEFAULT_BAND_WIDTH_PPM, DEFAULT_BUDGET_MS, DEFAULT_MAX_TOOLS,
    EvidenceBundle, EvidenceSourceRef, EvidentialClaim, FdeSummary, HarnessReport,
    SurvivalClockAssessment, ThreeQuestionFilter,
};

/// Builds the stochological `system` prompt with SQLite grounding and evidentiality contract.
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
    if let Some(ref scope) = bundle.regional_scope {
        ctx_parts.push(format!(
            "escopo multi-região unimesh (malha={}, região={}, {} municípios-folha; PublicDocuments Multi-Região são contexto administrativo oficial não-causal)",
            scope.mesh_id,
            scope.region_id,
            scope.leaf_territory_ids.len()
        ));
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
         5. Preserve obrigatoriamente as ressalvas metodológicas ativas no contexto (`small_population_lt_5k`, `small_live_births_lt_100`, `municipal_fallback`, `is_truncated`) e alerte para subnotificação inversa em canais de ouvidoria/algedonia.\n\
         6. Responda preferencialmente em JSON válido no formato:\n\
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

#[allow(dead_code)]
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
    let caveat_tags: Vec<&str> = [
        ("small_population_lt_5k", "pequeno-N populacional (<5 mil hab.)"),
        ("small_live_births_lt_100", "pequeno-N de nascidos vivos (<100)"),
        ("municipal_fallback", "herança de escala municipal (evitar falácia ecológica)"),
        ("is_truncated", "amostra oficial truncada (is_truncated=1)"),
    ]
    .into_iter()
    .filter_map(|(tag, label)| {
        let mentioned = bundle.archive_gaps.iter().any(|g| g.contains(tag))
            || bundle.context_lines.iter().any(|l| l.contains(tag));
        mentioned.then_some(label)
    })
    .collect();
    let caveat_suffix = if caveat_tags.is_empty() {
        String::new()
    } else {
        format!(" Ressalvas metodológicas preservadas: {}.", caveat_tags.join("; "))
    };
    ThreeQuestionFilter {
        falsifier: format!(
            "Vistoria presencial comunitária ou atualização oficial primária que contradiga os registros de {}.{}",
            bundle.territory_label,
            caveat_suffix
        ),
        downside_asymmetry: asymmetry,
        archive_blind_spots: blind_spots,
    }
}

fn is_sys_ref_id(ref_id: &str) -> bool {
    let up = ref_id.trim().to_ascii_uppercase();
    let canon_up = canonical_evidence_ref_id(ref_id).to_ascii_uppercase();
    up.starts_with("SYS:") || canon_up.starts_with("SYS:")
}

fn is_vec_s3_ref_id(ref_id: &str) -> bool {
    let up = ref_id.trim().to_ascii_uppercase();
    up.starts_with("VEC:S3") || up.starts_with("S3STAR:")
}

fn find_unverified_inline_refs(text: &str, valid_ref_ids: &HashSet<String>) -> usize {
    const PREFIXES: &[&str] = &[
        "DOSSIER:",
        "PROV:",
        "CONTRACT:",
        "CTR:",
        "SIG:",
        "S3STAR:",
        "QSA:",
        "REP:",
        "OI:",
        "BLINDSPOT:",
        "EQUIV:",
        "VEC:",
        "SYS:",
        "DIAG:",
        "ECA:",
    ];
    let mut blocked = 0usize;
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '[' | ']' | '(' | ')' | '{' | '}' | ',' | '.' | ';' | '"' | '\'' | '`'
            )
        });
        if tok.is_empty() {
            continue;
        }
        let up = tok.to_ascii_uppercase();
        if let Some(prefix) = PREFIXES.iter().find(|&&p| up.starts_with(p))
            && tok.len() > prefix.len()
            && !valid_ref_ids.contains(tok)
        {
            blocked += 1;
        }
    }
    blocked
}

/// Verifies LLM output against the real evidence bundle, runs `accept` + `observe_turn`,
/// and returns `(cleaned_answer, HarnessReport)`.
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
    let filter = default_three_question_filter(bundle);

    let answer_text = if let Some(structured) = parsed_json {
        let cleaned_answer = structured.answer.trim().to_owned();
        if !cleaned_answer.is_empty() {
            unverified_citations_blocked +=
                find_unverified_inline_refs(&cleaned_answer, &bundle.valid_ref_ids);
        }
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
            if c.text.trim().is_empty() {
                verified = false;
                unverified_citations_blocked += 1;
            }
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
                Some("web_external" | "unverified") => {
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
                None => String::from("deduction"),
                Some(_) => {
                    verified = false;
                    unverified_citations_blocked += 1;
                    String::from("unverified")
                }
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
                } else if !kept_refs.is_empty() {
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
                    let all_cited_neither = !cited_sources.is_empty()
                        && cited_sources
                            .iter()
                            .all(|s| s.fde == FdeState::Neither.as_str());
                    let has_sys_ref = kept_refs.iter().any(|r| is_sys_ref_id(r));
                    let has_unverified_vec_s3 = kept_refs.iter().any(|r| {
                        if !is_vec_s3_ref_id(r) {
                            return false;
                        }
                        let canon = canonical_evidence_ref_id(r);
                        !bundle.sources_consulted.iter().any(|s| {
                            canonical_evidence_ref_id(&s.ref_id) == canon
                                && s.fde == FdeState::True.as_str()
                        })
                    });

                    if all_cited_neither {
                        evid = String::from("archive_gap");
                    } else if evid == "official_record" && has_sys_ref {
                        let all_methodology = kept_refs
                            .iter()
                            .all(|r| r.trim() == "SYS:capiba-methodology");
                        evid = if all_methodology {
                            String::from("deduction")
                        } else {
                            String::from("archive_gap")
                        };
                    } else if evid == "official_record" && has_unverified_vec_s3 {
                        evid = String::from("archive_gap");
                    } else if evid == "official_record"
                        && kept_refs
                            .iter()
                            .all(|r| canonical_evidence_ref_id(r).starts_with("SIG:"))
                    {
                        evid = String::from("community_signal");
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

        // Keep deterministic `falsifier`, `downside_asymmetry`, and `archive_blind_spots`
        // immutable against LLM output (`EVO-B16`).
        let _ignored_llm_filter = structured.three_question_filter;
        reversible_options = structured
            .reversible_options
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .take(4)
            .collect();
        cleaned_answer
    } else {
        // Free-text response outside structured JSON has no verifiable grounding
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
        .any(|c| c.verified && !c.source_refs.is_empty() && !c.text.trim().is_empty());
    if !answer_text.is_empty() && !has_verified_claim && unverified_citations_blocked == 0 {
        unverified_citations_blocked += 1;
    }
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
        regional_scope: bundle.regional_scope.clone(),
        receipt_sha256,
    }
}

/// Builds a verifiable deterministic response based strictly on `EvidenceBundle`
/// when the external LLM provider is unavailable (`DEC-067` / fallback without losing grounding).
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

/// Builds an immediate deterministic `AlgedonicHalt` response for individual child/adolescent
/// rights-violation indicators (ECA/LGPD), without invoking the LLM.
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
        regional_scope: None,
        receipt_sha256,
    };

    (String::from(OFFICIAL_REDIRECT_MESSAGE), report)
}

/// Normalizes reference IDs for canonical deduplication without altering the value shown in `claim.source_refs`.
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
