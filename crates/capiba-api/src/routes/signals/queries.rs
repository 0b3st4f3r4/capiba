#![forbid(unsafe_code)]

//! Signal queries, verifiable PQC dossier generation, and official dispatch packs (Axis F / Fala.BR).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use capiba_store::algedonia_repo::{SignalDetailOut, SignalSummaryOut};
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{HybridPublicKeyInfo, HybridSignatureEnvelope};
use capiba_store::reputation_repo::{SimilarSignalOut, StructuralLoadOut};
use capiba_store::territory_repo::TopMandateOut;
use serde_json::{Value, json};

use crate::dto::{ListSignalsQuery, SimilarQuery};
use crate::error::ApiResult;
use crate::routes::privacy::{
    PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE, load_suppression_context,
    load_suppression_contexts_batch, redact_signal_detail, redact_signal_summary,
    redact_similar_signal, should_redact_signal,
};
use crate::security::{
    authorize_operator_or_citizen_async, header_str, verify_operator_headers_async,
};
use crate::state::AppState;

pub async fn list_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<ListSignalsQuery>,
) -> ApiResult<(HeaderMap, Json<Vec<SignalSummaryOut>>)> {
    let limit = q.limit.unwrap_or(100).clamp(1, 200);
    let offset = if let Some(ref raw_cursor) = q.cursor {
        let trimmed = raw_cursor.trim();
        if trimmed.is_empty() {
            q.offset.unwrap_or(0)
        } else {
            trimmed.parse::<usize>().map_err(|_| {
                StoreError::BadRequest(String::from(
                    "cursor inválido: informe um deslocamento inteiro >= 0.",
                ))
            })?
        }
    } else {
        q.offset.unwrap_or(0)
    };
    let (mut items, total_count) = state
        .oltp
        .list_signals_page(
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.trust_tier.as_deref(),
            q.min_stage,
            limit,
            offset,
        )
        .await?;

    let (supp_contexts, _) = load_suppression_contexts_batch(
        &state,
        items.iter().map(|s| s.territory_id.clone()),
        std::iter::empty(),
    )
    .await?;
    for sig in &mut items {
        if let Some(ctx) = supp_contexts.get(&sig.territory_id) {
            redact_signal_summary(sig, ctx, false);
        }
    }

    let mut headers = HeaderMap::new();
    let total_usize = usize::try_from(total_count.max(0)).unwrap_or(usize::MAX);
    if let Ok(v) = axum::http::HeaderValue::from_str(&total_count.to_string()) {
        headers.insert("x-capiba-total-count", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&limit.to_string()) {
        headers.insert("x-capiba-limit", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&offset.to_string()) {
        headers.insert("x-capiba-offset", v);
    }
    let next_off = offset.saturating_add(items.len());
    if next_off < total_usize
        && let Ok(v) = axum::http::HeaderValue::from_str(&next_off.to_string())
    {
        headers.insert("x-capiba-next-cursor", v);
    }

    Ok((headers, Json(items)))
}

pub async fn similar_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<SimilarQuery>,
) -> ApiResult<Json<Vec<SimilarSignalOut>>> {
    let limit = q.limit.clamp(1, 20);
    let mut items = state
        .oltp
        .find_similar_open_signals(
            &q.territory_id,
            q.policy_domain_code.as_deref(),
            q.facility_id.as_deref(),
            limit,
        )
        .await?;
    let (supp_contexts, embargoed_ids) = load_suppression_contexts_batch(
        &state,
        items.iter().map(|s| s.territory_id.clone()),
        items.iter().map(|s| s.id.clone()),
    )
    .await?;
    for sig in &mut items {
        if let Some(ctx) = supp_contexts.get(&sig.territory_id) {
            redact_similar_signal(sig, ctx, embargoed_ids.contains(&sig.id));
        }
    }
    Ok(Json(items))
}

pub async fn get_signal_detail_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<(HeaderMap, Json<SignalDetailOut>)> {
    let mut detail = state.oltp.get_signal_detail(&signal_id).await?;
    let ctx = load_suppression_context(&state, &detail.signal.territory_id).await?;
    let protected = redact_signal_detail(&mut detail, &ctx);
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-capiba-small-cell-protected",
        axum::http::HeaderValue::from_static(if protected { "1" } else { "0" }),
    );
    Ok((headers, Json(detail)))
}

pub async fn issue_dossier_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:dossier:v1|{}|{}",
        signal_id,
        nonce.as_deref().unwrap_or("")
    );
    authorize_operator_or_citizen_async(
        &state,
        &headers,
        false,
        nonce.as_deref(),
        None,
        "dossier",
        msg.as_bytes(),
    )
    .await?;
    let dossier = state
        .oltp
        .generate_verifiable_dossier(&signal_id, Some(Arc::clone(&state.keypair)))
        .await?;
    Ok(Json(dossier))
}

pub(super) fn format_ppm_pct(ppm: Option<i64>) -> String {
    match ppm {
        Some(v) => format!("{}.{}% ({v} ppm)", v / 10_000, (v.abs() % 10_000) / 1_000),
        None => String::from("N/D"),
    }
}

pub(super) fn format_anti_scapegoat_framing(load: &StructuralLoadOut) -> String {
    let v_struct_str = format_ppm_pct(load.v_struct_ppm);
    let v_op_str = format_ppm_pct(load.v_op_ppm);
    let diagnosis = match load.framing.as_str() {
        "structural_scarcity" => {
            "Escassez estrutural / subfinanciamento (`v_struct >= v_op`): a falha decorre de subdimensionamento orçamentário/rede (LOA, equipes e equipamentos), vedada a responsabilização simplista de servidores da ponta (cláusula anti-bode-expiatório)."
        }
        "operational_gap" => {
            "Déficit operacional/gerencial (`v_op > v_struct`): há dotação e capacidade estrutural mapeadas, porém baixa execução ou omissão administrativa na ponta gestora."
        }
        "balanced" => {
            "Carga equilibrada (`v_struct` e `v_op` abaixo do limiar crítico): a recorrência demanda apuração objetiva de SLA e resposta institucional."
        }
        _ => {
            "Carga estrutural em apuração (`framing = unknown`): dados completos de rede/LOA ainda em consolidação sem imputação arbitrária."
        }
    };
    format!(
        "- **Enquadramento Anti-Bode-Expiatório**: `{}` — {}  \n\
         - **Indicadores**: `v_struct` = {} | `v_op` = {} | Nível: {} (`{}`)  \n\
         - **Síntese Técnica**: {}",
        load.framing, diagnosis, v_struct_str, v_op_str, load.label, load.level, load.explanation
    )
}

pub(super) fn format_top_legislators_section(top: &[TopMandateOut]) -> String {
    if top.is_empty() {
        return String::from(
            "- **Dados TSE Pendentes**: Votações nominais do TSE ainda não foram ingeridas para este território (`top_legislators = []`; sem atribuição sintética — execute `sync-tse-dump` ou consulte o Portal de Dados Abertos do TSE).",
        );
    }
    top.iter()
        .enumerate()
        .map(|(idx, m)| {
            let party = m.party_acronym.as_deref().unwrap_or("S/PARTIDO");
            let share = format_ppm_pct(Some(m.vote_share_ppm));
            format!(
                "{}. **{}** ({}) — {} | Território: {} | Eleição {} | {} votos nominais ({}) | Fonte: {}",
                idx + 1,
                m.holder_name,
                party,
                m.role_title,
                m.territory_name,
                m.election_year,
                m.nominal_votes,
                share,
                m.source_name
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_legal_packs(
    detail: &SignalDetailOut,
    load: &StructuralLoadOut,
    top_legislators: &[TopMandateOut],
    target_names: &[String],
    judicial_names: &[String],
    ledger_seq: i64,
    ledger_hash: &str,
    digest_hex: &str,
    pk_info: &HybridPublicKeyInfo,
    sig_env: &HybridSignatureEnvelope,
) -> Value {
    let territory_label = detail
        .signal
        .territory_name
        .as_deref()
        .unwrap_or(&detail.signal.territory_id);
    let framing_block = format_anti_scapegoat_framing(load);
    let legislators_block = format_top_legislators_section(top_legislators);
    let targets_block = if target_names.is_empty() {
        String::from("- (Nenhum destinatário administrativo direto listado)")
    } else {
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let judicial_block = if judicial_names.is_empty() {
        String::from("- (Sem foro judicial de referência listado)")
    } else {
        judicial_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let attestation_block = format!(
        "## Lastro Criptográfico e Corroboração Comunitária (Zero PII)\n\
         - **Protocolo / Sinal**: `{}` (`{}`)  \n\
         - **Corroborações**: {} total ({} cidadãos independentes, {} organizações comunitárias)  \n\
         - **Audit Ledger SHA-256**: seq `{}` | `entry_hash` = `{}`  \n\
         - **Resumo SHA-256 do Ofício**: `{}`  \n\
         - **Assinatura PQC Híbrida (`{}`)**: `fingerprint` = `{}`  \n\
         - **Envelope Combinado**: `{}`",
        detail.signal.protocol_code,
        detail.signal.id,
        detail.corroborations.total,
        detail.corroborations.citizens,
        detail.corroborations.community_orgs,
        ledger_seq,
        ledger_hash,
        digest_hex,
        pk_info.signature_scheme,
        pk_info.key_fingerprint_sha256,
        sig_env.combined_signature_hex,
    );

    let falabr_lai_markdown = format!(
        "# PEDIDO DE ACESSO À INFORMAÇÃO (LAI) & MANIFESTAÇÃO FALA.BR / CGU\n\n\
         **Canal Oficial**: https://falabr.cgu.gov.br/  \n\
         **Base Legal**: Art. 5º, XXXIII e Art. 37 da CF/88; Lei nº 12.527/2011 (LAI, arts. 10–11, prazo 20 dias).  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## Objeto do Pedido (Zero PII)\n\
         {}\n\n\
         ## Quesitos Objetivos à Administração\n\
         1. Informar dotação autorizada, empenhada e paga na LOA vigente vinculada ao equipamento/política afetada.\n\
         2. Apresentar plano de recomposição ou cronograma de atendimento com responsável formal e prazo.\n\n\
         ## Diagnóstico Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Destinatários Competentes\n\
         {targets_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    let mp_tce_defensoria_markdown = format!(
        "# REPRESENTAÇÃO AO MINISTÉRIO PÚBLICO, TRIBUNAL DE CONTAS E DEFENSORIA PÚBLICA\n\n\
         **Base Legal**: Arts. 70–71, 127, 129 e 134 da CF/88; Lei nº 7.347/1985 (ACP); Lei nº 8.069/1990 (ECA, quando aplicável).  \n\
         **Território**: {territory_label} (`{}`) | **Estágio**: {} | **Confiança**: `{}`\n\n\
         ## Fatos Sanitizados e Evidência Corroborada\n\
         {}\n\n\
         ## Enquadramento Estrutural vs Operacional (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Órgãos Acionados & Foros de Referência\n\
         ### Destinatários Administrativos e de Controle\n\
         {targets_block}\n\n\
         ### Referências Judiciais / Garantidores\n\
         {judicial_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.signal.summary,
    );

    let acao_popular_minuta_markdown = format!(
        "# MINUTA DE AÇÃO POPULAR / LITÍGIO ESTRATÉGICO CÍVICO\n\n\
         **Fundamento Constitucional**: Art. 5º, LXXIII da CF/88 e Lei nº 4.717/1965 (Ação Popular) / Lei nº 7.347/1985.  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}`\n\n\
         ## 1. Dos Fatos e da Relevância Coletiva (Zero PII)\n\
         {}\n\n\
         ## 2. Da Prova de Lesividade / Omissão Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## 3. Dos Requerimentos Preliminares\n\
         - Juntada integral da execução orçamentária (LOA) e contratos vinculados.\n\
         - Adoção de medidas estruturais corretivas sem punição indevida de agentes sem meios materiais.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.summary,
    );

    let top_legislators_notice_markdown = format!(
        "# NOTIFICAÇÃO CÍVICA AOS PARLAMENTARES MAIS VOTADOS NO TERRITÓRIO (TOP-3 TSE)\n\n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## 1. Demanda Territorial Corroborada\n\
         {}\n\n\
         ## 2. Parlamentares Identificados no Território (Base TSE)\n\
         {legislators_block}\n\n\
         ## 3. Cobrança Orçamentária e Fiscalização (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         Solicita-se atuação legislativa (requerimento de informações, audiência pública e direcionamento de emendas/LOA) compatível com a natureza estrutural ou operacional diagnosticada.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    json!({
        "falabr_lai_markdown": falabr_lai_markdown,
        "mp_tce_defensoria_markdown": mp_tce_defensoria_markdown,
        "acao_popular_minuta_markdown": acao_popular_minuta_markdown,
        "top_legislators_notice_markdown": top_legislators_notice_markdown,
    })
}

/// Generates a dispatch-ready official protocol pack (Axis F): grounded formal notice +
/// validated official channels (.gov.br/.mp.br/.leg.br/.tc.br) + post-quantum
/// `ed25519+ml-dsa-65` signature + 1-touch legal packs with anti-scapegoat framing
/// (`v_struct` vs `v_op`) and TSE Top-3 legislators.
pub async fn signal_dispatch_pack_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let ctx = state.oltp.get_signal_dispatch_context(&signal_id).await?;
    let supp_ctx = load_suppression_context(&state, &ctx.detail.signal.territory_id).await?;
    if should_redact_signal(&supp_ctx, &ctx.detail.signal.embargo_status) {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:dispatch-pack:v1|{}|{}",
            signal_id,
            nonce.as_deref().unwrap_or("")
        );
        let is_operator = verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "dispatch-pack",
            msg.as_bytes(),
        )
        .await?
        .is_some();
        if !is_operator {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE),
            }
            .into());
        }
    }
    let detail = ctx.detail;
    let structural_load = ctx.structural_load;
    let top_legislators = ctx.top_legislators;

    let mut direct_targets = Vec::new();
    let mut judicial_refs = Vec::new();

    for t in &detail.targets {
        let channels = ctx
            .authority_channels
            .get(&t.authority_unit_id)
            .cloned()
            .unwrap_or_else(|| json!({}));
        let item = json!({
            "authority_unit_id": t.authority_unit_id,
            "authority_name": t.authority_name,
            "raci_role": t.raci_role,
            "activation_stage": t.activation_stage,
            "status": t.status,
            "official_channels": channels,
        });
        if t.status == "reference_only" {
            judicial_refs.push(item);
        } else {
            direct_targets.push(item);
        }
    }

    let target_names: Vec<String> = direct_targets
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let judicial_names: Vec<String> = judicial_refs
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let notice_markdown = format!(
        "# OFÍCIO CÍVICO ALGEDÔNICO — PROTOCOLO CAPIBA\n\n\
         **ID do Sinal**: `{}`  \n\
         **Território**: {} (`{}`)  \n\
         **Macrocampo LOA**: `{}` | **Natureza**: `{}` | **Gravidade**: {}/5  \n\
         **Estágio Atual**: {} | **Nível de Confiança**: `{}` ({} corroborações)  \n\
         **Fundamentação Legal**: Art. 37 e Art. 227 da CF/88; Lei nº 12.527/2011 (LAI); Lei nº 8.069/1990 (ECA).\n\n\
         ## Síntese Sanitizada (Zero PII)\n{}\n\n\
         ## Destinatários Competentes (Matriz 3D)\n{}\n\n\
         ## Canal Federal Subsidiário\n- Fala.BR / CGU: https://falabr.cgu.gov.br/\n",
        detail.signal.id,
        detail
            .signal
            .territory_name
            .as_deref()
            .unwrap_or(&detail.signal.territory_id),
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.demand_nature,
        detail.signal.severity,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.corroborations.total,
        detail.signal.summary,
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let digest_hex = hex::encode(capiba_core::sha256::sha256(notice_markdown.as_bytes()));
    let sig_env = state.keypair.sign(digest_hex.as_bytes())?;
    let pk_info = state.keypair.public_key_info();
    let legal_packs = build_legal_packs(
        &detail,
        &structural_load,
        &top_legislators,
        &target_names,
        &judicial_names,
        ctx.ledger_seq,
        &ctx.ledger_hash,
        &digest_hex,
        &pk_info,
        &sig_env,
    );

    Ok(Json(json!({
        "signal_id": detail.signal.id,
        "territory_id": detail.signal.territory_id,
        "territory_name": detail.signal.territory_name,
        "falabr_url": "https://falabr.cgu.gov.br/",
        "direct_dispatch_targets": direct_targets,
        "reference_only_judicial_targets": judicial_refs,
        "oficio_markdown": notice_markdown,
        "payload_sha256": digest_hex,
        "signature_scheme": pk_info.signature_scheme,
        "public_key_fingerprint": pk_info.key_fingerprint_sha256,
        "signature_hex": sig_env.combined_signature_hex,
        "signature_envelope": sig_env,
        "structural_load": structural_load,
        "top_legislators": top_legislators,
        "legal_packs": legal_packs,
        "generated_at": utc_now_iso(),
    })))
}
