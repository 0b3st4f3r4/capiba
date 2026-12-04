//! Conector Oficial CNES / DataSUS (Eixo B — Rede Física Pública do SUS:
//! UBS, CAPS, UPAs e Hospitais em 4 consultas paralelas).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::common::bairro_match::title_case_pt;
use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;
use crate::common::provenance::OfficialFetchOutcome;

const CNES_BASE: &str = "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos";

#[derive(Debug, Clone)]
pub struct CnesFacility {
    pub cnes_code: String,
    pub name: String,
    pub facility_type: &'static str,
    pub managing_sphere: &'static str,
    pub address: String,
    pub neighborhood: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

/// Busca estabelecimentos públicos reais do SUS (UBS, CAPS, UPA, Hospitais) no CNES/DataSUS,
/// consultando em paralelo os tipos públicos prioritários (`2`=UBS, `70`=CAPS, `73`=UPA, `5`=Hospital)
/// para evitar que clínicas privadas ocupem a primeira página em grandes metrópoles como São Paulo.
pub async fn fetch_cnes_public_facilities(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    let ibge6 = if ibge_code.len() >= 6 {
        &ibge_code[..6]
    } else {
        ibge_code
    };
    let summary_url = format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade=2,70,73,5");
    if !online || ibge_code.len() < 6 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    let Ok(client) = build_http_client(10) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url,
            detail: String::from("Falha ao inicializar cliente HTTP CNES."),
        };
    };

    let fetch_type = |tipo: u32| {
        let c = client.clone();
        let u = format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade={tipo}&limit=25&offset=0");
        async move {
            let resp = c.get(&u).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            resp.bytes().await.ok()
        }
    };

    let (r_ubs, r_caps, r_upa, r_hosp) = tokio::join!(
        fetch_type(2),
        fetch_type(70),
        fetch_type(73),
        fetch_type(5),
    );

    let responses = [r_ubs, r_caps, r_upa, r_hosp];
    let slices: Vec<&[u8]> = responses.iter().flatten().map(|b| b.as_ref()).collect();
    parse_cnes_responses(&slices, &summary_url)
}

pub(crate) fn parse_cnes_responses(
    responses: &[&[u8]],
    summary_url: &str,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    let mut combined_bytes = Vec::new();
    let mut ok_calls = 0_usize;
    let mut seen_codes: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();

    for raw_bytes in responses {
        ok_calls += 1;
        combined_bytes.extend_from_slice(raw_bytes);
        let Ok(val) = serde_json::from_slice::<Value>(raw_bytes) else {
            continue;
        };
        let Some(items) = val.get("estabelecimentos").and_then(Value::as_array) else {
            continue;
        };

        for it in items {
            let sphere_raw = it
                .get("descricao_esfera_administrativa")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_uppercase();
            let managing_sphere = if sphere_raw.contains("MUNICIPAL") {
                "municipal"
            } else if sphere_raw.contains("ESTADUAL") {
                "state"
            } else if sphere_raw.contains("FEDERAL") {
                "federal"
            } else {
                continue;
            };

            let unit_type = it
                .get("codigo_tipo_unidade")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let facility_type = match unit_type {
                1 | 2 | 4 | 15 | 32 => "ubs",
                5 | 7 | 20 | 21 | 73 => "hospital_or_upa",
                70 => "caps",
                _ => continue,
            };

            let code = match it.get("codigo_cnes") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            if !seen_codes.insert(code.clone()) {
                continue;
            }
            let raw_name = it
                .get("nome_fantasia")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| it.get("nome_razao_social").and_then(Value::as_str))
                .unwrap_or("Unidade de Saúde SUS");
            let name = title_case_pt(raw_name);
            let street = it
                .get("endereco_estabelecimento")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let num = it
                .get("numero_estabelecimento")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let bairro = it
                .get("bairro_estabelecimento")
                .and_then(Value::as_str)
                .map(|s| title_case_pt(s.trim()))
                .filter(|s| s.len() >= 2 && s.to_uppercase() != "NAO INFORMADO");

            let address = match (street.is_empty(), bairro.as_deref()) {
                (false, Some(b)) if !num.is_empty() => format!("{}, {} — {}", title_case_pt(street), num, b),
                (false, Some(b)) => format!("{} — {}", title_case_pt(street), b),
                (false, None) => title_case_pt(street),
                (true, Some(b)) => b.to_owned(),
                (true, None) => String::from("Rede Pública SUS (CNES)"),
            };

            let lat = it
                .get("latitude_estabelecimento_decimo_grau")
                .and_then(Value::as_f64)
                .filter(|v| (-35.0..=6.0).contains(v));
            let lon = it
                .get("longitude_estabelecimento_decimo_grau")
                .and_then(Value::as_f64)
                .filter(|v| (-75.0..=-32.0).contains(v));

            out.push(CnesFacility {
                cnes_code: code,
                name,
                facility_type,
                managing_sphere,
                address,
                neighborhood: bairro,
                lat,
                lon,
            });
            if out.len() >= 60 {
                break;
            }
        }
    }

    if ok_calls == 0 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url.to_owned(),
            detail: String::from("API CNES/DataSUS indisponível ou timeout nas consultas filtradas."),
        };
    }

    let hash = sha256_hex(&combined_bytes);
    if out.is_empty() {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2025),
            source_url: summary_url.to_owned(),
            payload_sha256: hash,
            detail: String::from(
                "Consultas CNES filtradas (UBS, CAPS, UPA, Hospital) retornaram HTTP 200 com 0 estabelecimentos públicos SUS próprios (zero medido).",
            ),
        };
    }

    let cnt = out.len();
    OfficialFetchOutcome::Ingested {
        items: out,
        reference_year: Some(2025),
        source_url: summary_url.to_owned(),
        payload_sha256: hash,
        detail: format!(
            "{cnt} estabelecimentos públicos reais do SUS (UBS/CAPS/UPA/Hospital) ingeridos via CNES/DataSUS."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cnes_http_200_returns_measured_zero() {
        let empty = br#"{"estabelecimentos":[]}"#;
        let out = parse_cnes_responses(&[empty.as_slice()], "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos");
        assert!(matches!(out, OfficialFetchOutcome::MeasuredZero { .. }));
    }
}

