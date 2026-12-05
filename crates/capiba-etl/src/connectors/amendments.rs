//! Conector Oficial TransfereGov / MGI — Emendas Parlamentares Reais
//! ("Transferências Especiais / Emendas Pix" 2023–2025, Eixo A).

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{SqlExec, SqlParam, SqliteConnRef};
use serde_json::Value;

use crate::common::bairro_match::slugify;
use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;
use crate::common::provenance::OfficialFetchOutcome;

const TRANSFEREGOV_EMENDAS_URL: &str =
    "https://api.transferegov.gestao.gov.br/transferenciasespeciais/plano_acao_especial";

#[derive(Debug, Clone)]
pub struct TransfereGovEmenda {
    pub id_plano_acao: String,
    pub codigo_emenda: String,
    pub ano: i64,
    pub parlamentar_codigo: String,
    pub parlamentar_nome: String,
    pub beneficiary_cnpj: String,
    pub policy_domain_code: &'static str,
    pub allocated_cents: i64,
    pub purpose: String,
}

fn map_transferegov_area_to_domain(area: &str) -> &'static str {
    let norm = normalize_pt_ascii(area);
    if norm.contains("12-educacao") || norm.contains("educacao") {
        "educacao"
    } else if norm.contains("10-saude") || norm.contains("saude") {
        "saude"
    } else if norm.contains("08-assistencia") || norm.contains("8-assistencia") || norm.contains("assistencia") {
        "assistencia_social"
    } else if norm.contains("14-direitos") || norm.contains("cidadania") {
        "infancia_juventude"
    } else if norm.contains("13-cultura") || norm.contains("27-desporto") || norm.contains("cultura") || norm.contains("desporto") {
        "cultura_esporte_lazer"
    } else if norm.contains("15-urbanismo") || norm.contains("16-habitacao") || norm.contains("17-saneamento") {
        "infraestrutura_saneamento_habitacao"
    } else if norm.contains("26-transporte") || norm.contains("transporte") {
        "mobilidade_transporte"
    } else if norm.contains("06-seguranca") || norm.contains("6-seguranca") || norm.contains("seguranca") {
        "seguranca_ordem_publica"
    } else if norm.contains("18-gestao ambiental") || norm.contains("ambiental") {
        "meio_ambiente_defesa_civil"
    } else {
        "orcamento_integridade_administracao"
    }
}

/// Busca Emendas Parlamentares reais (Transferências Especiais / Emendas Pix 2023–2025) para o município.
pub async fn fetch_transferegov_emendas_for_city(
    city_name: &str,
    uf: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<TransfereGovEmenda>> {
    let city_ascii = normalize_pt_ascii(city_name).to_uppercase();
    let encoded_pattern = format!("*MUNICIPIO*{city_ascii}*").replace(' ', "%20");
    let url = format!(
        "{TRANSFEREGOV_EMENDAS_URL}?uf_beneficiario_plano_acao=eq.{}&nome_beneficiario_plano_acao=ilike.{encoded_pattern}&ano_plano_acao=gte.2023&limit=50",
        uf.to_uppercase()
    );
    if !online || city_ascii.is_empty() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Modo offline ou nome do município ausente."),
        };
    }
    let Ok(client) = build_http_client(10) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Falha ao inicializar cliente HTTP TransfereGov."),
        };
    };
    let Ok(resp) = client.get(&url).send().await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Timeout ou erro de rede na API TransfereGov/MGI."),
        };
    };
    if !resp.status().is_success() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!("API TransfereGov respondeu HTTP {}.", resp.status()),
        };
    }
    let Ok(raw_bytes) = resp.bytes().await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Erro ao ler payload TransfereGov."),
        };
    };
    parse_transferegov_emendas_payload(&raw_bytes, &city_ascii, &url)
}

/// Interpreta o payload JSON HTTP 200 da API TransfereGov/MGI para o município.
/// Retorna `MeasuredZero` (nunca `EntityOmissionVerified`) quando há 0 emendas no payload.
pub(crate) fn parse_transferegov_emendas_payload(
    raw_bytes: &[u8],
    city_ascii: &str,
    url: &str,
) -> OfficialFetchOutcome<Vec<TransfereGovEmenda>> {
    let hash = sha256_hex(raw_bytes);
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(raw_bytes) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url.to_owned(),
            detail: String::from("JSON inválido retornado pelo TransfereGov."),
        };
    };

    // Filtra match exato do município (evita "MUNICIPIO DE SAO PAULO DO POTENGI" ao buscar "SAO PAULO")
    let target_a = format!("MUNICIPIO DE {city_ascii}");
    let target_b = format!("MUNICIPIO DA {city_ascii}");
    let target_c = format!("MUNICIPIO DO {city_ascii}");
    let target_d = format!("MUNICIPIO {city_ascii}");

    let mut out = Vec::new();
    for it in items {
        let benef_raw = it
            .get("nome_beneficiario_plano_acao")
            .and_then(Value::as_str)
            .unwrap_or("");
        let benef_norm = normalize_pt_ascii(benef_raw).to_uppercase();
        if benef_norm != target_a
            && benef_norm != target_b
            && benef_norm != target_c
            && benef_norm != target_d
            && !benef_norm.ends_with(&format!(" DE {city_ascii}"))
        {
            continue;
        }
        let id_plano = match it.get("id_plano_acao") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.clone(),
            _ => continue,
        };
        let parl_nome = it
            .get("nome_parlamentar_emenda_plano_acao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if parl_nome.is_empty() {
            continue;
        }
        let parl_cod = it
            .get("codigo_parlamentar_emenda_plano_acao")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| slugify(&parl_nome));
        let ano = it
            .get("ano_plano_acao")
            .and_then(Value::as_i64)
            .unwrap_or(2024);
        let custeio = it
            .get("valor_custeio_plano_acao")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .max(0.0);
        let invest = it
            .get("valor_investimento_plano_acao")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .max(0.0);
        let total_cents = ((custeio + invest) * 100.0).round() as i64;
        if total_cents <= 0 {
            continue;
        }
        let area = it
            .get("codigo_descricao_areas_politicas_publicas_plano_acao")
            .and_then(Value::as_str)
            .unwrap_or("Transferência Especial (Emenda Parlamentar)");
        let cod_emenda = it
            .get("codigo_emenda_parlamentar_formatado_plano_acao")
            .or_else(|| it.get("codigo_plano_acao"))
            .and_then(Value::as_str)
            .unwrap_or(&id_plano)
            .to_owned();
        let situacao = it
            .get("situacao_plano_acao")
            .and_then(Value::as_str)
            .unwrap_or("REGISTRADA");
        let cnpj = it
            .get("cnpj_beneficiario_plano_acao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        out.push(TransfereGovEmenda {
            id_plano_acao: id_plano,
            codigo_emenda: cod_emenda.clone(),
            ano,
            parlamentar_codigo: parl_cod,
            parlamentar_nome: parl_nome,
            beneficiary_cnpj: cnpj,
            policy_domain_code: map_transferegov_area_to_domain(area),
            allocated_cents: total_cents,
            purpose: format!("Emenda {cod_emenda} ({situacao}) — {area}"),
        });
    }

    if out.is_empty() {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2024),
            source_url: url.to_owned(),
            payload_sha256: hash,
            detail: String::from(
                "Consulta TransfereGov/MGI concluída (HTTP 200): nenhuma Transferência Especial registrada para o município em 2023–2025 (zero medido, não omissão).",
            ),
        };
    }

    let cnt = out.len();
    OfficialFetchOutcome::Ingested {
        items: out,
        reference_year: Some(2024),
        source_url: url.to_owned(),
        payload_sha256: hash,
        detail: format!(
            "{cnt} emendas parlamentares reais (Transferências Especiais) ingeridas via TransfereGov/MGI."
        ),
    }
}

pub fn persist_transferegov_emendas(
    tx: &Connection,
    mun_tid: &str,
    uf: &str,
    items: &[TransfereGovEmenda],
    now: &str,
) -> StoreResult<usize> {
    persist_transferegov_emendas_db(&SqliteConnRef(tx), mun_tid, uf, items, now)
}

pub fn persist_transferegov_emendas_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    uf: &str,
    items: &[TransfereGovEmenda],
    now: &str,
) -> StoreResult<usize> {
    if items.is_empty() {
        return Ok(0);
    }
    // Garante casa legislativa federal de referência para mandatos de deputados/senadores autores de emendas
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('congresso-br', NULL, 'Congresso Nacional (Câmara e Senado)', 'legislative',
                   'legislative_house', 'federal', 1, 20,
                   '{\"portal\":\"https://www.congressonacional.leg.br\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;

    let state_tid = format!("br-{}", uf.to_lowercase());
    let mut inserted = 0_usize;

    let sen_rows = tx.query_rows(
        "SELECT id, holder_name FROM mandates WHERE status = 'active' AND id LIKE 'mand-sen-%'",
        &[],
    )?;
    let sen_mandates: Vec<(String, String)> = sen_rows
        .into_iter()
        .filter_map(|r| {
            let id = r.get_string(0).ok()?;
            let name = r.get_string(1).ok()?;
            Some((id, normalize_pt_ascii(&name)))
        })
        .collect();

    for em in items {
        // Tenta casar pelo nome normalizado com um mandato real já existente (ex.: 81 Senadores!)
        let norm_author = normalize_pt_ascii(&em.parlamentar_nome);
        let existing_mandate = sen_mandates
            .iter()
            .find(|(_, norm_name)| norm_name == &norm_author)
            .map(|(id, _)| id.clone());

        let mandate_id = if let Some(mid) = existing_mandate {
            mid
        } else {
            let gab_id = format!("gab-fed-tg-{}", slugify(&em.parlamentar_codigo));
            let mid = format!("mand-fed-tg-{}", slugify(&em.parlamentar_codigo));
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, escalation_target_id, sla_days,
                    official_channels_json, active, created_at
                 ) VALUES (?1, 'congresso-br', ?2, 'legislative', 'parliamentary_office', 'federal',
                           1, 'congresso-br', 20, '{}', 1, ?3)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(&gab_id),
                    SqlParam::from(format!(
                        "Gabinete Parlamentar — {} (TransfereGov)",
                        em.parlamentar_nome
                    )),
                    SqlParam::from(now),
                ],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'secondary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(&gab_id), SqlParam::from(&state_tid)],
            )?;
            tx.execute(
                "INSERT INTO mandates (
                    id, authority_unit_id, legislative_house_id, holder_name,
                    role_title, tse_candidate_sq, party_acronym, term_start,
                    term_end, status, public_source_url, created_at
                 ) VALUES (?1, ?2, 'congresso-br', ?3, 'Parlamentar Federal (Autor de Emenda — TransfereGov)',
                           ?4, NULL, '2023-02-01', '2027-01-31', 'active',
                           'https://www.gov.br/transferegov', ?5)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(&mid),
                    SqlParam::from(&gab_id),
                    SqlParam::from(&em.parlamentar_nome),
                    SqlParam::from(format!("TG-{}", em.parlamentar_codigo)),
                    SqlParam::from(now),
                ],
            )?;
            mid
        };

        let em_id = format!("emenda-tg-{}", em.id_plano_acao);
        tx.execute(
            "INSERT INTO parliamentary_amendments (
                id, mandate_id, territory_id, policy_domain_code, facility_id,
                fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, 0, ?7,
                       'TransfereGov / MGI — Transferências Especiais (API Oficial)', ?8)
             ON CONFLICT(id) DO UPDATE SET
                allocated_cents = excluded.allocated_cents,
                purpose = excluded.purpose,
                updated_at = excluded.updated_at",
            &[
                SqlParam::from(&em_id),
                SqlParam::from(&mandate_id),
                SqlParam::from(mun_tid),
                SqlParam::from(em.policy_domain_code),
                SqlParam::from(em.ano),
                SqlParam::from(em.allocated_cents),
                SqlParam::from(&em.purpose),
                SqlParam::from(now),
            ],
        )?;
        inserted += 1;
    }

    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_transferegov_http_200_returns_measured_zero_never_omission() {
        let out = parse_transferegov_emendas_payload(
            b"[]",
            "RECIFE",
            "https://api.transferegov.gestao.gov.br/transferenciasespeciais/plano_acao_especial",
        );
        assert!(matches!(out, OfficialFetchOutcome::MeasuredZero { .. }));
    }
}


