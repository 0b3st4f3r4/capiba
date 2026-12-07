//! Conector Oficial CNES / DataSUS (Eixo B — Rede Física Pública do SUS:
//! UBS, CAPS, UPAs e Hospitais via `cnes.datasus.gov.br/services/estabelecimentos`
//! com fallback para `apidadosabertos.saude.gov.br`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::neighborhood_match::{
    BairroIndex, TargetMunicipalities, TargetMunicipality, find_managing_authority_for_domain_db,
    resolve_target_municipalities_db, slugify,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, list_ftp_dir_curl, source_cache_dir,
    stream_download_ftp_curl,
};
use crate::common::provenance::{
    OfficialFetchOutcome, record_outcome_provenance_with_meta_db,
};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};

const CNES_SERVICES_BASE: &str = "https://cnes.datasus.gov.br/services/estabelecimentos";
const CNES_SERVICES_REFERER: &str = "https://cnes.datasus.gov.br/pages/estabelecimentos/consulta.jsp";
const CNES_BASE: &str = "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos";
const CNES_FTP_DIR_URL: &str = "ftp://ftp.datasus.gov.br/cnes/";
const CNES_DEFAULT_BULK_ZIP: &str = "BASE_DE_DADOS_CNES_202610.ZIP";
/// Limite explícito de buscas de detalhe HTTP por município no CNES/DataSUS (todos os demais
/// estabelecimentos públicos do catálogo municipal continuam sendo ingeridos a partir da lista base,
/// e qualquer truncamento residual é marcado em `territory_data_provenance.is_truncated`).
const MAX_CNES_DETAIL_REQUESTS_PER_CITY: usize = 250;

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

use crate::common::neighborhood_match::title_case_pt;

fn json_str_or_num(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() { None } else { Some(t.to_owned()) }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().replace(',', ".").parse::<f64>().ok(),
        _ => None,
    }
}

fn classify_cnes_unit_type(unit_code: i64, ds_tipo: Option<&str>, name: &str) -> Option<&'static str> {
    match unit_code {
        1 | 2 | 4 | 15 | 32 | 71 | 72 | 74 => return Some("ubs"),
        5 | 7 | 20 | 21 | 61 | 62 | 73 => return Some("hospital_or_upa"),
        70 => return Some("caps"),
        _ => {}
    }
    let combined = normalize_pt_ascii(&format!("{} {}", ds_tipo.unwrap_or(""), name));
    if combined.contains("caps") || combined.contains("psicossocial") {
        Some("caps")
    } else if combined.contains("hospital")
        || combined.contains("upa")
        || combined.contains("pronto atendimento")
        || combined.contains("pronto socorro")
        || combined.contains("maternidade")
    {
        Some("hospital_or_upa")
    } else if combined.contains("unidade basica")
        || combined.contains("centro de saude")
        || combined.contains("posto de saude")
        || combined.contains("saude da familia")
        || combined.contains("policlinica")
        || combined.contains("ubs")
        || combined.contains("usf")
    {
        Some("ubs")
    } else {
        None
    }
}

fn infer_cnes_services_sphere(item: &Value, detail: Option<&Value>) -> Option<&'static str> {
    let nat = json_str_or_num(item.get("natJuridica"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("natJuridica"))))
        .unwrap_or_default();
    let nat_digits = digits_only(&nat);
    let atende_sus = json_str_or_num(item.get("atendeSus"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("atendeSus"))))
        .unwrap_or_default()
        .to_uppercase();
    // Aceita entidades filantrópicas/sem fins lucrativos (CONCLA 3xxx ou grupo "3") conveniadas ao SUS
    if nat_digits.starts_with('3') {
        return (atende_sus == "S").then_some("community_nonprofit");
    }
    // Aceita administração pública (natJuridica == "1" ou 1xxx com atendeSus == "S")
    if nat_digits != "1" && !(atende_sus == "S" && nat_digits.starts_with('1')) {
        return None;
    }
    let esfera = json_str_or_num(item.get("coEsferaAdministrativa"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("coEsferaAdministrativa"))))
        .unwrap_or_default()
        .to_uppercase();
    let gestao = json_str_or_num(item.get("gestao")).unwrap_or_default().to_uppercase();
    let emp = normalize_pt_ascii(
        item.get("noEmpresarial")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if esfera == "1" || esfera == "M" || (esfera.is_empty() && gestao == "M") {
        Some("municipal")
    } else if esfera == "2" || esfera == "E" || (esfera.is_empty() && gestao == "E") || emp.contains("estado ") || emp.contains("secretaria estadual") {
        Some("state")
    } else if esfera == "3" || esfera == "F" || emp.contains("federal") || emp.contains("ebserh") || emp.contains("ministerio") {
        Some("federal")
    } else {
        Some("municipal")
    }
}

fn cnes_service_priority(name: &str) -> u8 {
    let norm = normalize_pt_ascii(name);
    if norm.contains("caps") || norm.contains("upa") || norm.contains("hospital") {
        0
    } else if norm.contains("ubs") || norm.contains("usf") || norm.contains("psf") || norm.contains("policlinica") || norm.contains("centro de saude") {
        1
    } else {
        2
    }
}

pub(crate) struct CnesOnlineFetchResult {
    pub outcome: OfficialFetchOutcome<Vec<CnesFacility>>,
    pub source_total_records: Option<i64>,
    pub is_truncated: bool,
}

/// Faz o parsing da lista do serviço oficial `cnes.datasus.gov.br/services/estabelecimentos?municipio={ibge6}`
/// combinada com os detalhes por `id` (`/services/estabelecimentos/{id}`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_cnes_services_payload(
    list_bytes: &[u8],
    details_by_id: &HashMap<String, Vec<u8>>,
    source_url: &str,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    parse_cnes_services_payload_with_meta(list_bytes, details_by_id, source_url, None).outcome
}

pub(crate) fn parse_cnes_services_payload_with_meta(
    list_bytes: &[u8],
    details_by_id: &HashMap<String, Vec<u8>>,
    source_url: &str,
    public_candidates_len_opt: Option<usize>,
) -> CnesOnlineFetchResult {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(list_bytes) else {
        return CnesOnlineFetchResult {
            outcome: OfficialFetchOutcome::SourceUnavailable {
                source_url: source_url.to_owned(),
                detail: String::from("JSON inválido na resposta CNES DataSUS."),
            },
            source_total_records: None,
            is_truncated: false,
        };
    };

    let public_candidates_len = public_candidates_len_opt.unwrap_or_else(|| {
        items
            .iter()
            .filter(|it| {
                json_str_or_num(it.get("id")).is_some()
                    && infer_cnes_services_sphere(it, None).is_some()
            })
            .count()
    });
    let is_truncated = public_candidates_len > MAX_CNES_DETAIL_REQUESTS_PER_CITY;

    let mut combined_bytes = list_bytes.to_vec();
    let mut seen_codes: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();

    for it in &items {
        let id_str = match json_str_or_num(it.get("id")) {
            Some(s) => s,
            None => continue,
        };
        let detail_val: Option<Value> = details_by_id.get(&id_str).and_then(|b| {
            combined_bytes.extend_from_slice(b);
            serde_json::from_slice::<Value>(b).ok()
        });
        let Some(managing_sphere) = infer_cnes_services_sphere(it, detail_val.as_ref()) else {
            continue;
        };
        let code = match json_str_or_num(it.get("cnes")) {
            Some(c) => c,
            None => continue,
        };
        let raw_name = it
            .get("noFantasia")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| it.get("noEmpresarial").and_then(Value::as_str))
            .unwrap_or("Unidade de Saúde SUS");
        let name = title_case_pt(raw_name);

        let unit_code = detail_val
            .as_ref()
            .and_then(|d| json_str_or_num(d.get("coTipoEstabelecimento")))
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let ds_tipo = detail_val
            .as_ref()
            .and_then(|d| d.get("dsTpUnidade").and_then(Value::as_str));
        let Some(facility_type) = classify_cnes_unit_type(unit_code, ds_tipo, raw_name) else {
            continue;
        };
        if !seen_codes.insert(code.clone()) {
            continue;
        }

        let street = detail_val
            .as_ref()
            .and_then(|d| d.get("noLogradouro").and_then(Value::as_str))
            .unwrap_or("")
            .trim();
        let num = detail_val
            .as_ref()
            .and_then(|d| d.get("nuEndereco").and_then(Value::as_str))
            .unwrap_or("")
            .trim();
        let bairro = detail_val
            .as_ref()
            .and_then(|d| d.get("bairro").and_then(Value::as_str))
            .map(|s| title_case_pt(s.trim()))
            .filter(|s| s.len() >= 2 && s.to_uppercase() != "NAO INFORMADO");

        let address = match (street.is_empty(), bairro.as_deref()) {
            (false, Some(b)) if !num.is_empty() => format!("{}, {} — {}", title_case_pt(street), num, b),
            (false, Some(b)) => format!("{} — {}", title_case_pt(street), b),
            (false, None) => title_case_pt(street),
            (true, Some(b)) => b.to_owned(),
            (true, None) => String::from("Rede Pública SUS (CNES/DataSUS)"),
        };

        let lat = detail_val
            .as_ref()
            .and_then(|d| json_f64(d.get("nuLatitude")))
            .filter(|v| (-35.0..=6.0).contains(v));
        let lon = detail_val
            .as_ref()
            .and_then(|d| json_f64(d.get("nuLongitude")))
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
    }

    let hash = sha256_hex(&combined_bytes);
    if out.is_empty() {
        if is_truncated {
            return CnesOnlineFetchResult {
                outcome: OfficialFetchOutcome::SourceUnavailable {
                    source_url: source_url.to_owned(),
                    detail: format!(
                        "CNES/DataSUS retornou {public_candidates_len} candidatos públicos (> {MAX_CNES_DETAIL_REQUESTS_PER_CITY}), mas nenhum detalhe pôde ser classificado (truncamento na API)."
                    ),
                },
                source_total_records: Some(public_candidates_len as i64),
                is_truncated: true,
            };
        }
        return CnesOnlineFetchResult {
            outcome: OfficialFetchOutcome::MeasuredZero {
                reference_year: Some(2025),
                source_url: source_url.to_owned(),
                payload_sha256: hash,
                detail: String::from(
                    "Consulta CNES/DataSUS (/services/estabelecimentos) retornou HTTP 200 com 0 estabelecimentos públicos SUS próprios (zero medido).",
                ),
            },
            source_total_records: Some(0),
            is_truncated: false,
        };
    }

    let cnt = out.len();
    let source_total = if is_truncated {
        public_candidates_len as i64
    } else {
        public_candidates_len.max(cnt) as i64
    };
    CnesOnlineFetchResult {
        outcome: OfficialFetchOutcome::Ingested {
            items: out,
            reference_year: Some(2025),
            source_url: source_url.to_owned(),
            payload_sha256: hash,
            detail: format!(
                "{cnt} estabelecimentos públicos reais do SUS (UBS/CAPS/UPA/Hospital) ingeridos via CNES/DataSUS."
            ),
        },
        source_total_records: Some(source_total),
        is_truncated,
    }
}

async fn fetch_cnes_via_datasus_services(
    client: &reqwest::Client,
    ibge6: &str,
) -> Option<CnesOnlineFetchResult> {
    let list_url = format!("{CNES_SERVICES_BASE}?municipio={ibge6}");
    let headers = [("Referer", CNES_SERVICES_REFERER), ("Accept", "application/json")];
    let (status, list_bytes) = get_bytes_with_retry(client, &list_url, &headers, 2).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let Value::Array(items) = serde_json::from_slice::<Value>(&list_bytes).ok()? else {
        return None;
    };

    // Busca detalhes completos para até `MAX_CNES_DETAIL_REQUESTS_PER_CITY` unidades prioritárias;
    // sinaliza `is_truncated = true` e `source_total_records` real sempre que exceder o teto.
    let mut public_ids: Vec<(u8, String)> = Vec::new();
    for it in &items {
        if infer_cnes_services_sphere(it, None).is_none() {
            continue;
        }
        let Some(id_str) = json_str_or_num(it.get("id")) else {
            continue;
        };
        let nome = it
            .get("noFantasia")
            .and_then(Value::as_str)
            .unwrap_or("");
        public_ids.push((cnes_service_priority(nome), id_str));
    }
    let public_candidates_len = public_ids.len();
    public_ids.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    public_ids.truncate(MAX_CNES_DETAIL_REQUESTS_PER_CITY);

    let mut details_by_id: HashMap<String, Vec<u8>> = HashMap::with_capacity(public_ids.len());
    for chunk in public_ids.chunks(8) {
        let mut futs = Vec::with_capacity(chunk.len());
        for (_, id_str) in chunk {
            let c = client.clone();
            let id_owned = id_str.clone();
            let d_url = format!("{CNES_SERVICES_BASE}/{id_owned}");
            futs.push(async move {
                let res = get_bytes_with_retry(&c, &d_url, &headers, 1).await.ok()?;
                if (200..300).contains(&res.0) {
                    Some((id_owned, res.1))
                } else {
                    None
                }
            });
        }
        for fut in futs {
            if let Some((id_owned, bytes)) = fut.await {
                details_by_id.insert(id_owned, bytes);
            }
        }
    }

    Some(parse_cnes_services_payload_with_meta(
        &list_bytes,
        &details_by_id,
        &list_url,
        Some(public_candidates_len),
    ))
}

/// Busca estabelecimentos públicos reais do SUS (UBS, CAPS, UPA, Hospitais) no CNES/DataSUS,
/// utilizando `cnes.datasus.gov.br/services/estabelecimentos` como primário e `apidadosabertos` como fallback.
pub async fn fetch_cnes_public_facilities(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    fetch_cnes_public_facilities_with_meta(ibge_code, online)
        .await
        .outcome
}

pub(crate) async fn fetch_cnes_public_facilities_with_meta(
    ibge_code: &str,
    online: bool,
) -> CnesOnlineFetchResult {
    let ibge6 = if ibge_code.len() >= 6 {
        &ibge_code[..6]
    } else {
        ibge_code
    };
    let primary_url = format!("{CNES_SERVICES_BASE}?municipio={ibge6}");
    let summary_url = format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade=2,70,73,5");
    if !online || ibge_code.len() < 6 {
        return CnesOnlineFetchResult {
            outcome: OfficialFetchOutcome::SourceUnavailable {
                source_url: primary_url,
                detail: String::from("Modo offline ou código IBGE inválido."),
            },
            source_total_records: None,
            is_truncated: false,
        };
    }
    let Ok(client) = build_http_client(18) else {
        return CnesOnlineFetchResult {
            outcome: OfficialFetchOutcome::SourceUnavailable {
                source_url: primary_url,
                detail: String::from("Falha ao inicializar cliente HTTP CNES."),
            },
            source_total_records: None,
            is_truncated: false,
        };
    };

    if let Some(res) = fetch_cnes_via_datasus_services(&client, ibge6).await
        && !matches!(res.outcome, OfficialFetchOutcome::SourceUnavailable { .. })
    {
        return res;
    }

    let fetch_type = |tipo: u32| {
        let c = client.clone();
        let u = format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade={tipo}&limit=25&offset=0");
        async move {
            let (status, bytes) = get_bytes_with_retry(&c, &u, &[], 1).await.ok()?;
            if (200..300).contains(&status) {
                Some(bytes)
            } else {
                None
            }
        }
    };

    let (r_ubs, r_caps, r_upa, r_hosp) = tokio::join!(
        fetch_type(2),
        fetch_type(70),
        fetch_type(73),
        fetch_type(5),
    );

    let responses = [r_ubs, r_caps, r_upa, r_hosp];
    let slices: Vec<&[u8]> = responses.iter().flatten().map(Vec::as_slice).collect();
    let outcome = parse_cnes_responses(&slices, &summary_url);
    let src_total = match &outcome {
        OfficialFetchOutcome::Ingested { items, .. } => Some(items.len() as i64),
        OfficialFetchOutcome::MeasuredZero { .. } => Some(0),
        _ => None,
    };
    CnesOnlineFetchResult {
        outcome,
        source_total_records: src_total,
        is_truncated: false,
    }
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
            let raw_name = it
                .get("nome_fantasia")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| it.get("nome_razao_social").and_then(Value::as_str))
                .unwrap_or("Unidade de Saúde SUS");
            let Some(facility_type) = classify_cnes_unit_type(unit_type, None, raw_name) else {
                continue;
            };

            let code = match it.get("codigo_cnes") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            if !seen_codes.insert(code.clone()) {
                continue;
            }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnesBatchReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub facilities_upserted: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn persist_cnes_facilities_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    uf: &str,
    city_name: &str,
    center_lat: Option<f64>,
    center_lon: Option<f64>,
    items: &[CnesFacility],
    bairro_idx: &BairroIndex,
    now: &str,
) -> StoreResult<usize> {
    persist_cnes_facilities_with_extra_db(
        tx,
        mun_tid,
        uf,
        city_name,
        center_lat,
        center_lon,
        items,
        bairro_idx,
        None,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn persist_cnes_facilities_with_extra_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    uf: &str,
    city_name: &str,
    center_lat: Option<f64>,
    center_lon: Option<f64>,
    items: &[CnesFacility],
    bairro_idx: &BairroIndex,
    extra_meta_by_cnes: Option<&HashMap<String, Value>>,
    now: &str,
) -> StoreResult<usize> {
    let uf_low = uf.to_lowercase();
    let prefix = format!("{uf_low}-{}", slugify(city_name));
    let sec_saude: Option<String> = find_managing_authority_for_domain_db(tx, mun_tid, "saude");
    let ses_uf_candidate = format!("ses-{uf_low}");
    let ses_uf: Option<String> = tx
        .query_opt(
            "SELECT id FROM authority_units WHERE id = ?1",
            &[SqlParam::from(ses_uf_candidate.as_str())],
        )?
        .and_then(|r| r.get_string(0).ok());
    let ms_br: Option<String> = tx
        .query_opt(
            "SELECT id FROM authority_units WHERE id = 'ms-br'",
            &[],
        )?
        .and_then(|r| r.get_string(0).ok());

    let upsert_fac_sql = "INSERT INTO public_facilities (
            id, territory_id, facility_type, managing_sphere, policy_domain_code,
            managing_authority_id, name, address, lat, lon, source_name, external_id,
            metadata_json, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 'saude', ?5, ?6, ?7, ?8, ?9,
                   'CNES / DataSUS Ministério da Saúde (API Oficial)', ?10, ?11, ?12)
         ON CONFLICT(id) DO UPDATE SET
            territory_id = EXCLUDED.territory_id,
            facility_type = EXCLUDED.facility_type,
            managing_sphere = EXCLUDED.managing_sphere,
            managing_authority_id = COALESCE(EXCLUDED.managing_authority_id, public_facilities.managing_authority_id),
            name = EXCLUDED.name,
            address = EXCLUDED.address,
            lat = COALESCE(EXCLUDED.lat, public_facilities.lat),
            lon = COALESCE(EXCLUDED.lon, public_facilities.lon),
            metadata_json = EXCLUDED.metadata_json,
            updated_at = EXCLUDED.updated_at";

    let mut count = 0_usize;
    for cf in items {
        let terr_id = bairro_idx.resolve(mun_tid, cf.neighborhood.as_deref());
        let fid = format!("fac-{prefix}-cnes-{}", cf.cnes_code);
        let managing_auth: Option<&str> = match cf.managing_sphere {
            "state" => ses_uf.as_deref().or(sec_saude.as_deref()),
            "federal" => ms_br.as_deref().or(sec_saude.as_deref()),
            _ => sec_saude.as_deref(),
        };
        let mut meta_obj = serde_json::Map::new();
        meta_obj.insert(String::from("cnes"), json!(cf.cnes_code));
        meta_obj.insert(String::from("official"), json!(true));
        if let Some(extra_map) = extra_meta_by_cnes
            && let Some(Value::Object(extra_obj)) = extra_map.get(&cf.cnes_code)
        {
            for (k, v) in extra_obj {
                meta_obj.insert(k.clone(), v.clone());
            }
        }
        let meta_json = Value::Object(meta_obj).to_string();
        tx.execute(
            upsert_fac_sql,
            &[
                SqlParam::from(fid.as_str()),
                SqlParam::from(terr_id.as_str()),
                SqlParam::from(cf.facility_type),
                SqlParam::from(cf.managing_sphere),
                SqlParam::from(managing_auth),
                SqlParam::from(cf.name.as_str()),
                SqlParam::from(cf.address.as_str()),
                SqlParam::from(cf.lat.or(center_lat)),
                SqlParam::from(cf.lon.or(center_lon)),
                SqlParam::from(cf.cnes_code.as_str()),
                SqlParam::from(meta_json.as_str()),
                SqlParam::from(now),
            ],
        )?;
        count += 1;
    }
    Ok(count)
}

/// Sincroniza estabelecimentos públicos do SUS (`cnes.datasus.gov.br/services/estabelecimentos`)
/// em lote para municípios ativos (ou filtrados por `--uf` / `--limit`).
pub async fn sync_cnes_batch_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<CnesBatchReport> {
    db.init_schema()?;
    let mut targets = resolve_target_municipalities_db(db, uf_filter)?;
    targets
        .list
        .sort_by(|a, b| b.is_active.cmp(&a.is_active).then_with(|| a.id.cmp(&b.id)));
    let selected: Vec<_> = match limit {
        Some(n) if n > 0 => targets.list.into_iter().take(n).collect(),
        _ => targets.list,
    };
    let mun_id_refs: Vec<&str> = selected.iter().map(|m| m.id.as_str()).collect();
    let bairro_idx = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let centroids_by_tid: HashMap<String, (Option<f64>, Option<f64>)> = db
        .query_rows(
            "SELECT id, centroid_lat, centroid_lon FROM territories WHERE level = 'municipality'",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, (r.get_opt_f64(1)?, r.get_opt_f64(2)?))))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let mut report = CnesBatchReport {
        municipalities_checked: selected.len(),
        municipalities_ingested: 0,
        municipalities_measured_zero: 0,
        municipalities_unavailable: 0,
        facilities_upserted: 0,
    };

    for mun in &selected {
        let fetch_res = fetch_cnes_public_facilities_with_meta(&mun.ibge7, online).await;
        let outcome = fetch_res.outcome;
        let now = utc_now_iso();
        let (clat, clon) = centroids_by_tid.get(&mun.id).copied().unwrap_or((None, None));
        db.in_transaction(|tx| {
            match &outcome {
                OfficialFetchOutcome::Ingested { items, .. } => {
                    report.facilities_upserted += persist_cnes_facilities_db(
                        tx,
                        &mun.id,
                        &mun.uf,
                        &mun.name,
                        clat,
                        clon,
                        items,
                        &bairro_idx,
                        &now,
                    )?;
                    report.municipalities_ingested += 1;
                }
                OfficialFetchOutcome::MeasuredZero { .. } => {
                    report.municipalities_measured_zero += 1;
                }
                OfficialFetchOutcome::SourceUnavailable { .. } => {
                    report.municipalities_unavailable += 1;
                }
                _ => {}
            }
            let source_total = fetch_res.source_total_records.or(match &outcome {
                OfficialFetchOutcome::Ingested { items, .. } => Some(items.len() as i64),
                OfficialFetchOutcome::MeasuredZero { .. } => Some(0),
                _ => None,
            });
            let meta = ProvenanceMeta {
                source_total_records: source_total,
                is_truncated: fetch_res.is_truncated,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            };
            record_outcome_provenance_with_meta_db(
                tx,
                &mun.id,
                "B",
                "cnes_datasus",
                "Ministério da Saúde — CNES/DataSUS (Estabelecimentos Públicos SUS)",
                &outcome,
                |v| v.len() as i64,
                &now,
                &meta,
            )?;
            Ok(())
        })?;
        if online {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    }

    Ok(report)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnesBulkReport {
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub reference_year: i64,
    pub rows_read_estabelecimentos: usize,
    pub rows_read_leitos: usize,
    pub rows_read_carga_horaria: usize,
    #[serde(default)]
    pub rows_read_equipamentos: usize,
    pub municipalities_ingested: usize,
    pub facilities_upserted: usize,
    pub indicators_upserted: usize,
    pub total_leitos_sus: i64,
    pub total_leitos_uti: i64,
    #[serde(default)]
    pub total_leitos_uti_sus: i64,
    #[serde(default)]
    pub total_leitos_uti_total: i64,
    #[serde(default)]
    pub private_sus_facilities_ingested: usize,
    #[serde(default)]
    pub private_2xxx_excluded: usize,
}

fn classify_cnes_bulk_facility_type(tp_unidade: i64, name: &str) -> &'static str {
    classify_cnes_unit_type(tp_unidade, None, name).unwrap_or("other")
}

#[allow(clippy::too_many_arguments)]
fn infer_bulk_cnes_sphere(
    nat_jur: &str,
    esfera: &str,
    gestao: &str,
    razao: &str,
    has_sus_beds_or_equip: bool,
    has_sus_workload: bool,
    tp_unidade: i64,
    facility_type: &str,
) -> Option<(&'static str, bool)> {
    let nat = digits_only(nat_jur);
    let esf = esfera.trim().to_ascii_uppercase();
    // Entidades sem fins lucrativos / filantrópicas (CONCLA 3xxx): admitidas apenas se
    // houver vínculo SUS comprovado em leitos/equipamentos SUS ou carga horária SUS ('S').
    if nat.starts_with('3') && nat.len() >= 4 {
        return (has_sus_beds_or_equip || has_sus_workload).then_some(("community_nonprofit", false));
    }
    // Entidades privadas (CONCLA 2xxx): admitidas exclusivamente se houver leitos/equipamentos
    // SUS ativos OU carga horária SUS em tipos assistenciais elegíveis, vedando consultório
    // isolado (`tp_unidade == 22`) e `ubs`. Gravadas como `community_nonprofit` (CHECK do schema)
    // com marcador `cnes_sphere_detail = "private_sus_contracted"` em `metadata_json`.
    if nat.starts_with('2') {
        let sus_contracted = nat.len() >= 4
            && tp_unidade != 22
            && facility_type != "ubs"
            && (has_sus_beds_or_equip
                || (has_sus_workload
                    && matches!(tp_unidade, 5 | 7 | 20 | 21 | 36 | 39 | 62 | 70 | 73)));
        return sus_contracted.then_some(("community_nonprofit", true));
    }
    // Aceita administração pública (natureza jurídica 1xxx) ou esfera pública explícita 1/2/3 (M/E/F)
    let is_public_nat = nat.starts_with('1') && nat.len() >= 4;
    let is_public_esf = matches!(esf.as_str(), "1" | "2" | "3" | "M" | "E" | "F");
    if !is_public_nat && !is_public_esf {
        return None;
    }
    if matches!(nat.as_str(), "1015" | "1040" | "1074" | "1104" | "1139" | "1163" | "1201" | "1236" | "1252")
        || matches!(esf.as_str(), "3" | "F")
    {
        return Some(("federal", false));
    }
    if matches!(nat.as_str(), "1023" | "1058" | "1082" | "1112" | "1147" | "1171" | "1210" | "1260")
        || matches!(esf.as_str(), "2" | "E")
    {
        return Some(("state", false));
    }
    if matches!(nat.as_str(), "1031" | "1066" | "1120" | "1155" | "1180" | "1228" | "1244" | "1279")
        || matches!(esf.as_str(), "1" | "M")
    {
        return Some(("municipal", false));
    }
    let norm = normalize_pt_ascii(razao).to_uppercase();
    if norm.contains("EBSERH") || norm.contains("MINISTERIO") || norm.contains("UNIVERSIDADE FEDERAL") {
        Some(("federal", false))
    } else if gestao.eq_ignore_ascii_case("E") || norm.contains("SECRETARIA ESTADUAL") || norm.contains("ESTADO ") {
        Some(("state", false))
    } else {
        Some(("municipal", false))
    }
}

fn is_valid_cnes_id(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    let up = t.to_ascii_uppercase();
    if matches!(
        up.as_str(),
        "NAO INFORMADO" | "NÃO INFORMADO" | "NULL" | "NONE" | "N/A" | "-" | "NA"
    ) {
        return false;
    }
    if t.bytes().all(|b| b == b'0') || t.bytes().all(|b| b == b'9') {
        return false;
    }
    true
}

fn generate_ephemeral_run_salt() -> String {
    let mut h1 = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    nanos.hash(&mut h1);
    std::process::id().hash(&mut h1);
    let seed = format!("{nanos}:{}:{}", std::process::id(), h1.finish());
    sha256_hex(seed.as_bytes())
}

fn hash_ephemeral_u128(run_salt: &str, val: &str) -> u128 {
    let hex = sha256_hex(format!("{run_salt}:{val}").as_bytes());
    u128::from_str_radix(&hex[..32], 16).unwrap_or(0)
}

fn find_cnes_zip_entry(archive: &mut zip::ZipArchive<File>, prefix: &str) -> Option<usize> {
    let p_low = prefix.to_ascii_lowercase();
    (0..archive.len())
        .filter_map(|i| {
            let e = archive.by_index(i).ok()?;
            let name = e.name().ok()?.to_ascii_lowercase();
            let base = name.rsplit('/').next().unwrap_or(&name);
            (base.starts_with(&p_low) && base.ends_with(".csv")).then_some((i, e.size()))
        })
        .max_by_key(|&(_, sz)| sz)
        .map(|(i, _)| i)
}

fn stream_csv_lines<R: Read, F: FnMut(&HashMap<String, usize>, &[String]) -> StoreResult<()>>(
    reader: R,
    mut on_row: F,
) -> StoreResult<usize> {
    let mut buf_reader = BufReader::with_capacity(131_072, reader);
    let mut header_bytes = Vec::new();
    let hn = buf_reader
        .read_until(b'\n', &mut header_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho CSV CNES bulk: {e}")))?;
    if hn == 0 {
        return Ok(0);
    }
    let header_line = decode_latin1_or_utf8(&header_bytes);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line.trim_end(), delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let mut line_bytes = Vec::with_capacity(2048);
    let mut rows = 0_usize;
    loop {
        line_bytes.clear();
        let n = buf_reader
            .read_until(b'\n', &mut line_bytes)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV CNES bulk: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_latin1_or_utf8(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        rows += 1;
        let cols = parse_delimited_line(trimmed, delim);
        on_row(&headers, &cols)?;
    }
    Ok(rows)
}

#[derive(Default)]
struct CnesMunCapacity {
    facilities_count: usize,
    privados_sus_conveniados: usize,
    samu_unidades_sediadas: usize,
    samu_centrais_regulacao: usize,
    leitos_total: i64,
    leitos_sus: i64,
    leitos_uti_sus: i64,
    leitos_uti_total: i64,
    leitos_uti_adulto_sus: i64,
    leitos_uti_pediatrico_sus: i64,
    leitos_uti_neonatal_sus: i64,
    carga_horaria_amb_h: i64,
    carga_horaria_hosp_h: i64,
    carga_horaria_outros_h: i64,
    equip_respiradores_sus: i64,
    equip_tomografos_sus: i64,
    equip_dialise_sus: i64,
    profissionais_hashes: HashSet<u128>,
    equipes_hashes: HashSet<u128>,
}

fn classify_uti_bed_age_group(co_leito: &str, ds_leito: &str) -> Option<&'static str> {
    match co_leito.trim() {
        "74" | "75" | "76" | "85" | "86" => return Some("adulto"),
        "77" | "78" | "79" => return Some("pediatrico"),
        "80" | "81" | "82" => return Some("neonatal"),
        _ => {}
    }
    let norm = normalize_pt_ascii(ds_leito);
    if norm.contains("neonat") {
        Some("neonatal")
    } else if norm.contains("pediatr") {
        Some("pediatrico")
    } else if norm.contains("adult") || norm.contains("coronari") {
        Some("adulto")
    } else {
        None
    }
}

fn classify_critical_equipment(co_equip: &str, ds_equip: &str) -> Option<&'static str> {
    let norm = normalize_pt_ascii(ds_equip);
    if norm.contains("respirador") || norm.contains("ventilador") {
        return Some("respiradores");
    }
    if norm.contains("tomograf") {
        return Some("tomografos");
    }
    if norm.contains("dialis") {
        return Some("dialise");
    }
    let code_trim = co_equip.trim().trim_start_matches('0');
    match code_trim {
        "65" => Some("respiradores"),
        "3" => Some("tomografos"),
        "83" | "84" => Some("dialise"),
        _ => None,
    }
}

struct ParsedCnesBulkRow {
    mun_id: String,
    uf: String,
    city_name: String,
    facility: CnesFacility,
    extra_meta: Option<Value>,
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R_KM: f64 = 6371.0;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
    2.0 * R_KM * a.sqrt().min(1.0).asin()
}

fn infer_cnes_period_from_filename(path: &Path) -> (i64, Option<String>) {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let digits: String = name.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4
        && let Ok(yr) = digits[..4].parse::<i64>()
        && (2020..=2035).contains(&yr)
    {
        let period = if digits.len() >= 6
            && let Ok(mm) = digits[4..6].parse::<u32>()
            && (1..=12).contains(&mm)
        {
            Some(format!("{yr}-{mm:02}"))
        } else {
            Some(yr.to_string())
        };
        return (yr, period);
    }
    (2026, None)
}

fn ingest_cnes_bulk_zip_db(
    db: &CivicSqlDb,
    zip_path: &Path,
    targets: &TargetMunicipalities,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CnesBulkReport> {
    let (ref_year, ref_period) = infer_cnes_period_from_filename(zip_path);
    let mut mun_by_ibge6: HashMap<&str, &TargetMunicipality> =
        HashMap::with_capacity(targets.list.len());
    for m in &targets.list {
        if m.ibge7.len() >= 6 {
            mun_by_ibge6.insert(&m.ibge7[..6], m);
        }
    }

    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir ZIP CNES {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| StoreError::BadRequest(format!("ZIP CNES inválido {}: {e}", zip_path.display())))?;

    let estab_idx = find_cnes_zip_entry(&mut archive, "tbEstabelecimento").ok_or_else(|| {
        StoreError::BadRequest(String::from("Arquivo tbEstabelecimento*.csv ausente no ZIP CNES."))
    })?;
    let leito_idx = find_cnes_zip_entry(&mut archive, "rlEstabComplementar")
        .or_else(|| find_cnes_zip_entry(&mut archive, "rlEstabLeito"));
    let carga_idx = find_cnes_zip_entry(&mut archive, "tbCargaHorariaSus");
    let equipe_idx = find_cnes_zip_entry(&mut archive, "tbEquipe")
        .or_else(|| find_cnes_zip_entry(&mut archive, "rlEstabEquipe"));
    let tb_equip_idx = find_cnes_zip_entry(&mut archive, "tbEquipamento");
    let rl_equip_idx = find_cnes_zip_entry(&mut archive, "rlEstabEquipamento");

    // Pré-varredura segregada em leitos/equipamentos SUS vs carga horária SUS ('S') antes de
    // filtrar `tbEstabelecimento`, habilitando CONCLA 3xxx e 2xxx contratualizados sob regra restrita.
    let mut sus_beds_or_equip_units: HashSet<String> = HashSet::new();
    let mut sus_workload_units: HashSet<String> = HashSet::new();
    if let Some(idx) = leito_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| {
                StoreError::BadRequest(format!(
                    "Erro pré-varredura rlEstabComplementar/rlEstabLeito: {e}"
                ))
            })?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let qt_sus = get("qt_sus").parse::<i64>().unwrap_or(0);
            if !co_unidade.is_empty() && qt_sus > 0 {
                sus_beds_or_equip_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }
    if let Some(idx) = rl_equip_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| {
                StoreError::BadRequest(format!("Erro pré-varredura rlEstabEquipamento: {e}"))
            })?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let ind_sus = get("ind_sus");
            let qt_uso = get("qt_uso").parse::<i64>().unwrap_or(0);
            if !co_unidade.is_empty()
                && qt_uso > 0
                && (ind_sus == "1" || ind_sus.eq_ignore_ascii_case("S"))
            {
                sus_beds_or_equip_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }
    if let Some(idx) = carga_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro pré-varredura tbCargaHorariaSus: {e}")))?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let sus_flag = get("tp_sus_nao_sus");
            if !co_unidade.is_empty() && sus_flag.eq_ignore_ascii_case("S") {
                sus_workload_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }

    let mut centroids_by_tid: HashMap<String, (Option<f64>, Option<f64>)> = HashMap::new();
    let mut centroids_by_ibge6: HashMap<String, (f64, f64)> = HashMap::new();
    for r in db.query_rows(
        "SELECT id, ibge_code, centroid_lat, centroid_lon FROM territories WHERE level = 'municipality'",
        &[],
    )? {
        let tid = r.get_string(0)?;
        let ibge_opt = r.get_opt_string(1)?;
        let clat = r.get_opt_f64(2)?;
        let clon = r.get_opt_f64(3)?;
        centroids_by_tid.insert(tid, (clat, clon));
        if let (Some(code), Some(la), Some(lo)) = (ibge_opt, clat, clon)
            && code.len() >= 6
        {
            centroids_by_ibge6.insert(code[..6].to_owned(), (la, lo));
        }
    }

    let mut unit_to_mun: HashMap<String, String> = HashMap::new();
    let mut facilities_out: Vec<ParsedCnesBulkRow> = Vec::new();
    let mut cap_by_mun: HashMap<String, CnesMunCapacity> = HashMap::new();
    let mut private_sus_facilities_ingested = 0_usize;
    let mut private_2xxx_excluded = 0_usize;
    let run_salt = generate_ephemeral_run_salt();

    let rows_read_estabelecimentos = {
        let entry = archive
            .by_index(estab_idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbEstabelecimento: {e}")))?;
        stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let desab = get("co_motivo_desab");
            if !desab.is_empty() {
                return Ok(());
            }
            let is_valid_ibge6 =
                |d: &str| d.len() >= 6 && d[..6].bytes().any(|b| b != b'0');
            let co_mun = digits_only(get("co_municipio"));
            let codufmun = digits_only(get("codufmun"));
            let co_mun_gestor = digits_only(get("co_municipio_gestor"));
            let (ibge6, used_gestor_fallback) = if is_valid_ibge6(&co_mun) {
                (&co_mun[..6], false)
            } else if is_valid_ibge6(&codufmun) {
                (&codufmun[..6], false)
            } else if is_valid_ibge6(&co_mun_gestor) {
                (&co_mun_gestor[..6], true)
            } else {
                ("", false)
            };
            let Some(&mun) = mun_by_ibge6.get(ibge6) else {
                return Ok(());
            };
            let co_unidade = get("co_unidade");
            let nat = get("co_natureza_jur");
            let esf = get("co_esfera_administrativa");
            let gestao = get("tp_gestao");
            let razao = get("no_razao_social");
            let co_cnes = digits_only(get("co_cnes"));
            if co_cnes.is_empty() {
                return Ok(());
            }
            let raw_name = {
                let f = get("no_fantasia");
                if f.is_empty() { razao } else { f }
            };
            let name = if raw_name.is_empty() {
                format!("Unidade SUS {co_cnes}")
            } else {
                title_case_pt(raw_name)
            };
            let tp_unidade = get("tp_unidade").parse::<i64>().unwrap_or(0);
            let facility_type = classify_cnes_bulk_facility_type(tp_unidade, &name);
            let has_sus_beds_or_equip =
                !co_unidade.is_empty() && sus_beds_or_equip_units.contains(co_unidade);
            let has_sus_workload =
                !co_unidade.is_empty() && sus_workload_units.contains(co_unidade);
            let Some((sphere, is_private_sus_contracted)) = infer_bulk_cnes_sphere(
                nat,
                esf,
                gestao,
                razao,
                has_sus_beds_or_equip,
                has_sus_workload,
                tp_unidade,
                facility_type,
            ) else {
                if digits_only(nat).starts_with('2') {
                    private_2xxx_excluded += 1;
                }
                return Ok(());
            };

            let street = get("no_logradouro");
            let num = get("nu_endereco");
            let bairro_raw = get("no_bairro");
            let bairro = (!bairro_raw.is_empty() && !bairro_raw.eq_ignore_ascii_case("NAO INFORMADO"))
                .then(|| title_case_pt(bairro_raw));
            let address = match (street.is_empty(), bairro.as_deref()) {
                (false, Some(b)) if !num.is_empty() => format!("{}, {} — {}", title_case_pt(street), num, b),
                (false, Some(b)) => format!("{} — {}", title_case_pt(street), b),
                (false, None) => title_case_pt(street),
                (true, Some(b)) => b.to_owned(),
                (true, None) => String::from("Rede Pública SUS (CNES Bulk)"),
            };
            let lat = get("nu_latitude")
                .replace(',', ".")
                .parse::<f64>()
                .ok()
                .filter(|v| (-35.0..=6.0).contains(v));
            let lon = get("nu_longitude")
                .replace(',', ".")
                .parse::<f64>()
                .ok()
                .filter(|v| (-75.0..=-32.0).contains(v));

            let mut meta_map = serde_json::Map::new();
            if gestao.eq_ignore_ascii_case("E")
                && is_valid_ibge6(&co_mun_gestor)
                && let (Some(flat), Some(flon)) = (lat, lon)
                && let Some(&(glat, glon)) = centroids_by_ibge6.get(&co_mun_gestor[..6])
            {
                let dist_km = haversine_km(flat, flon, glat, glon);
                if dist_km > 50.0 {
                    meta_map.insert(String::from("gestor_location_divergence"), json!(true));
                    meta_map.insert(String::from("tp_gestao"), json!("E"));
                    meta_map.insert(String::from("co_municipio_gestor"), json!(&co_mun_gestor[..6]));
                    meta_map.insert(
                        String::from("gestor_centroid_distance_km"),
                        json!((dist_km * 10.0).round() / 10.0),
                    );
                    meta_map.insert(
                        String::from("resolved_via_gestor_fallback"),
                        json!(used_gestor_fallback),
                    );
                    meta_map.insert(
                        String::from("gestor_divergence_note"),
                        json!(format!(
                            "Coordenadas ({flat:.4}, {flon:.4}) divergem {dist_km:.1} km do município gestor {} sob tp_gestao='E'",
                            &co_mun_gestor[..6]
                        )),
                    );
                }
            }
            if is_private_sus_contracted {
                meta_map.insert(String::from("cnes_sphere_detail"), json!("private_sus_contracted"));
                meta_map.insert(String::from("private_sus_contracted"), json!(true));
                meta_map.insert(String::from("co_natureza_jur"), json!(digits_only(nat)));
            }
            let extra_meta = (!meta_map.is_empty()).then_some(Value::Object(meta_map));

            if !co_unidade.is_empty() {
                unit_to_mun.insert(co_unidade.to_owned(), mun.id.clone());
            }
            let mun_cap = cap_by_mun.entry(mun.id.clone()).or_default();
            mun_cap.facilities_count += 1;
            if is_private_sus_contracted {
                mun_cap.privados_sus_conveniados += 1;
                private_sus_facilities_ingested += 1;
            }
            if tp_unidade == 42 {
                mun_cap.samu_unidades_sediadas += 1;
            } else if tp_unidade == 76 {
                mun_cap.samu_centrais_regulacao += 1;
            }
            facilities_out.push(ParsedCnesBulkRow {
                mun_id: mun.id.clone(),
                uf: mun.uf.clone(),
                city_name: mun.name.clone(),
                facility: CnesFacility {
                    cnes_code: co_cnes,
                    name,
                    facility_type,
                    managing_sphere: sphere,
                    address,
                    neighborhood: bairro,
                    lat,
                    lon,
                },
                extra_meta,
            });
            Ok(())
        })?
    };

    let mut rows_read_leitos = 0_usize;
    let mut has_typed_uti_cols = false;
    if let Some(idx) = leito_idx {
        let entry = archive.by_index(idx).map_err(|e| {
            StoreError::BadRequest(format!("Erro rlEstabComplementar/rlEstabLeito: {e}"))
        })?;
        rows_read_leitos = stream_csv_lines(entry, |hdr, cols| {
            if !has_typed_uti_cols
                && (hdr.contains_key("co_leito")
                    || hdr.contains_key("ds_leito")
                    || hdr.contains_key("no_leito"))
            {
                has_typed_uti_cols = true;
            }
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let Some(mun_id) = unit_to_mun.get(co_unidade) else {
                return Ok(());
            };
            let qt_exist = get("qt_exist").parse::<i64>().unwrap_or(0).max(0);
            let qt_sus = get("qt_sus").parse::<i64>().unwrap_or(0).max(0);
            let tp_leito = {
                let t = get("co_tipo_leito");
                if t.is_empty() {
                    get("tp_leito")
                } else {
                    t
                }
            }
            .trim();
            let co_leito = get("co_leito");
            let ds_leito = {
                let d = get("ds_leito");
                if d.is_empty() { get("no_leito") } else { d }
            };
            let is_uti = tp_leito == "3"
                || matches!(
                    co_leito,
                    "74" | "75" | "76" | "77" | "78" | "79" | "80" | "81" | "82" | "83" | "85" | "86"
                )
                || normalize_pt_ascii(ds_leito).contains("uti");
            let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
            entry_cap.leitos_total += qt_exist;
            entry_cap.leitos_sus += qt_sus;
            if is_uti {
                entry_cap.leitos_uti_sus += qt_sus;
                entry_cap.leitos_uti_total += qt_exist;
                match classify_uti_bed_age_group(co_leito, ds_leito) {
                    Some("adulto") => entry_cap.leitos_uti_adulto_sus += qt_sus,
                    Some("pediatrico") => entry_cap.leitos_uti_pediatrico_sus += qt_sus,
                    Some("neonatal") => entry_cap.leitos_uti_neonatal_sus += qt_sus,
                    _ => {}
                }
            }
            Ok(())
        })?;
    }

    let mut rows_read_carga_horaria = 0_usize;
    let mut has_carga_amb_col = false;
    let mut has_carga_hosp_col = false;
    let mut has_carga_outros_col = false;
    if let Some(idx) = carga_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbCargaHorariaSus: {e}")))?;
        rows_read_carga_horaria = stream_csv_lines(entry, |hdr, cols| {
            let get_any = |names: &[&str]| -> Option<&str> {
                names.iter().find_map(|&n| {
                    hdr.get(n)
                        .and_then(|&i| cols.get(i))
                        .map(|s| s.trim())
                })
            };
            let amb_names = [
                "qt_carga_horaria_amb",
                "qt_carga_horaria_ambulatorial",
                "carga_horaria_amb",
            ];
            let hosp_names = [
                "qt_carga_horaria_hosp",
                "qt_carga_horaria_hospitalar",
                "carga_horaria_hosp",
            ];
            let outros_names = [
                "qt_carga_horaria_outros",
                "qt_carga_horaria_outras",
                "carga_horaria_outros",
            ];
            if !has_carga_amb_col && amb_names.iter().any(|n| hdr.contains_key(*n)) {
                has_carga_amb_col = true;
            }
            if !has_carga_hosp_col && hosp_names.iter().any(|n| hdr.contains_key(*n)) {
                has_carga_hosp_col = true;
            }
            if !has_carga_outros_col && outros_names.iter().any(|n| hdr.contains_key(*n)) {
                has_carga_outros_col = true;
            }
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let Some(mun_id) = unit_to_mun.get(co_unidade) else {
                return Ok(());
            };
            let sus_flag = get("tp_sus_nao_sus");
            if !sus_flag.is_empty() && !sus_flag.eq_ignore_ascii_case("S") {
                return Ok(());
            }
            let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
            let prof_id = get("co_profissional_sus");
            if is_valid_cnes_id(prof_id) {
                entry_cap
                    .profissionais_hashes
                    .insert(hash_ephemeral_u128(&run_salt, prof_id));
            }
            let eq_id = get("co_equipe");
            if is_valid_cnes_id(eq_id) {
                entry_cap
                    .equipes_hashes
                    .insert(hash_ephemeral_u128(&run_salt, eq_id));
            }
            if let Some(amb_raw) = get_any(&amb_names)
                && let Ok(h) = amb_raw.parse::<i64>()
                && h > 0
            {
                entry_cap.carga_horaria_amb_h += h;
            }
            if let Some(hosp_raw) = get_any(&hosp_names)
                && let Ok(h) = hosp_raw.parse::<i64>()
                && h > 0
            {
                entry_cap.carga_horaria_hosp_h += h;
            }
            if let Some(outros_raw) = get_any(&outros_names)
                && let Ok(h) = outros_raw.parse::<i64>()
                && h > 0
            {
                entry_cap.carga_horaria_outros_h += h;
            }
            Ok(())
        })?;
    }

    let mut equip_names_by_code: HashMap<String, String> = HashMap::new();
    if let Some(idx) = tb_equip_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbEquipamento: {e}")))?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let cod = get("co_equipamento");
            let desc = {
                let d = get("ds_equipamento");
                if d.is_empty() { get("no_equipamento") } else { d }
            };
            if !cod.is_empty() && !desc.is_empty() {
                equip_names_by_code.insert(cod.to_owned(), desc.to_owned());
                let trimmed = cod.trim_start_matches('0');
                if !trimmed.is_empty() {
                    equip_names_by_code.insert(trimmed.to_owned(), desc.to_owned());
                }
            }
            Ok(())
        })?;
    }

    let mut rows_read_equipamentos = 0_usize;
    if let Some(idx) = rl_equip_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro rlEstabEquipamento: {e}")))?;
        rows_read_equipamentos = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let co_unidade = get("co_unidade");
            let Some(mun_id) = unit_to_mun.get(co_unidade) else {
                return Ok(());
            };
            let sus_qty = if hdr.contains_key("qt_sus") {
                get("qt_sus").parse::<i64>().unwrap_or(0).max(0)
            } else {
                let sus_flag = {
                    let s = get("ind_sus");
                    if s.is_empty() { get("tp_sus_nao_sus") } else { s }
                };
                if !sus_flag.is_empty()
                    && !sus_flag.eq_ignore_ascii_case("S")
                    && sus_flag != "1"
                {
                    0
                } else {
                    let uso = get("qt_uso").parse::<i64>().unwrap_or(0).max(0);
                    if uso > 0 {
                        uso
                    } else {
                        let ex = get("qt_existente");
                        if ex.is_empty() { get("qt_exist") } else { ex }
                            .parse::<i64>()
                            .unwrap_or(0)
                            .max(0)
                    }
                }
            };
            if sus_qty <= 0 {
                return Ok(());
            }
            let co_equip = {
                let c = get("co_equipamento");
                if c.is_empty() { get("co_tipo_equipamento") } else { c }
            };
            let ds_equip = {
                let d = get("ds_equipamento");
                if !d.is_empty() {
                    d
                } else {
                    equip_names_by_code
                        .get(co_equip)
                        .or_else(|| equip_names_by_code.get(co_equip.trim_start_matches('0')))
                        .map(String::as_str)
                        .unwrap_or("")
                }
            };
            if let Some(kind) = classify_critical_equipment(co_equip, ds_equip) {
                let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
                match kind {
                    "respiradores" => entry_cap.equip_respiradores_sus += sus_qty,
                    "tomografos" => entry_cap.equip_tomografos_sus += sus_qty,
                    "dialise" => entry_cap.equip_dialise_sus += sus_qty,
                    _ => {}
                }
            }
            Ok(())
        })?;
    }

    if let Some(idx) = equipe_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbEquipe: {e}")))?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let get = |name: &str| -> &str {
                hdr.get(name)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
                    .unwrap_or("")
            };
            let mun_opt = {
                let cu = get("co_unidade");
                if let Some(mid) = unit_to_mun.get(cu) {
                    Some(mid.as_str())
                } else {
                    let ib6 = digits_only(get("co_municipio"));
                    mun_by_ibge6.get(ib6.as_str()).map(|m| m.id.as_str())
                }
            };
            let Some(mun_id) = mun_opt else {
                return Ok(());
            };
            let seq = get("seq_equipe");
            let cod = if !seq.is_empty() { seq } else { get("co_equipe") };
            if is_valid_cnes_id(cod) {
                cap_by_mun
                    .entry(mun_id.to_owned())
                    .or_default()
                    .equipes_hashes
                    .insert(hash_ephemeral_u128(&run_salt, cod));
            }
            Ok(())
        })?;
    }

    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_idx = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;

    struct CnesMunBatchRows {
        uf: String,
        city_name: String,
        facilities: Vec<CnesFacility>,
        extra_meta: HashMap<String, Value>,
    }
    let mut by_mun_rows: HashMap<String, CnesMunBatchRows> = HashMap::new();
    for row in facilities_out {
        let entry = by_mun_rows
            .entry(row.mun_id)
            .or_insert_with(|| CnesMunBatchRows {
                uf: row.uf,
                city_name: row.city_name,
                facilities: Vec::new(),
                extra_meta: HashMap::new(),
            });
        if let Some(extra) = row.extra_meta {
            entry.extra_meta.insert(row.facility.cnes_code.clone(), extra);
        }
        entry.facilities.push(row.facility);
    }

    let now = utc_now_iso();
    let mut facilities_upserted = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut municipalities_ingested = 0_usize;
    let mut total_leitos_sus = 0_i64;
    let mut total_leitos_uti_sus = 0_i64;
    let mut total_leitos_uti_total = 0_i64;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'CNES/DataSUS — Base Nacional Bulk (Oficial)', ?6, ?7)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    for mun_chunk in targets.list.chunks(200) {
        db.in_transaction(|tx| {
            for mun in mun_chunk {
                let cap = cap_by_mun.get(&mun.id);
                let fac_count = cap.map_or(0, |c| c.facilities_count);
                if let Some(mun_rows) = by_mun_rows.get(&mun.id) {
                    let (clat, clon) = centroids_by_tid.get(&mun.id).copied().unwrap_or((None, None));
                    facilities_upserted += persist_cnes_facilities_with_extra_db(
                        tx,
                        &mun.id,
                        &mun_rows.uf,
                        &mun_rows.city_name,
                        clat,
                        clon,
                        &mun_rows.facilities,
                        &bairro_idx,
                        (!mun_rows.extra_meta.is_empty()).then_some(&mun_rows.extra_meta),
                        &now,
                    )?;
                }
                if let Some(c) = cap {
                    municipalities_ingested += 1;
                    let leitos_uti_sus = c.leitos_uti_sus.min(c.leitos_sus);
                    total_leitos_sus += c.leitos_sus;
                    total_leitos_uti_sus += leitos_uti_sus;
                    total_leitos_uti_total += c.leitos_uti_total;
                    let mut metrics = vec![
                        ("cnes_estabelecimentos_publicos_total", c.facilities_count as f64, "unidades"),
                        ("cnes_estabelecimentos_privados_sus_conveniados", c.privados_sus_conveniados as f64, "unidades"),
                        ("cnes_samu_unidades_sediadas", c.samu_unidades_sediadas as f64, "unidades"),
                        ("cnes_samu_centrais_regulacao", c.samu_centrais_regulacao as f64, "centrais"),
                        ("cnes_leitos_total", c.leitos_total as f64, "leitos"),
                        ("cnes_leitos_sus", c.leitos_sus as f64, "leitos"),
                        ("cnes_leitos_uti", leitos_uti_sus as f64, "leitos"),
                        ("cnes_leitos_uti_sus", leitos_uti_sus as f64, "leitos"),
                        ("cnes_leitos_uti_total", c.leitos_uti_total as f64, "leitos"),
                    ];
                    if has_typed_uti_cols {
                        metrics.push((
                            "cnes_leitos_uti_adulto_sus",
                            c.leitos_uti_adulto_sus.min(leitos_uti_sus) as f64,
                            "leitos",
                        ));
                        metrics.push((
                            "cnes_leitos_uti_pediatrico_sus",
                            c.leitos_uti_pediatrico_sus.min(leitos_uti_sus) as f64,
                            "leitos",
                        ));
                        metrics.push((
                            "cnes_leitos_uti_neonatal_sus",
                            c.leitos_uti_neonatal_sus.min(leitos_uti_sus) as f64,
                            "leitos",
                        ));
                    }
                    if rows_read_carga_horaria > 0 {
                        metrics.push((
                            "cnes_profissionais_sus",
                            c.profissionais_hashes.len() as f64,
                            "profissionais",
                        ));
                    }
                    if has_carga_amb_col {
                        metrics.push((
                            "cnes_carga_horaria_amb_h",
                            c.carga_horaria_amb_h as f64,
                            "horas",
                        ));
                    }
                    if has_carga_hosp_col {
                        metrics.push((
                            "cnes_carga_horaria_hosp_h",
                            c.carga_horaria_hosp_h as f64,
                            "horas",
                        ));
                    }
                    if has_carga_outros_col {
                        metrics.push((
                            "cnes_carga_horaria_outros_h",
                            c.carga_horaria_outros_h as f64,
                            "horas",
                        ));
                    }
                    if has_carga_amb_col || has_carga_hosp_col || has_carga_outros_col {
                        let total_h = c.carga_horaria_amb_h
                            + c.carga_horaria_hosp_h
                            + c.carga_horaria_outros_h;
                        metrics.push((
                            "cnes_carga_horaria_sus_total_h",
                            total_h as f64,
                            "horas",
                        ));
                        let profs = c.profissionais_hashes.len();
                        if profs >= 10 {
                            metrics.push((
                                "cnes_horas_sus_por_profissional_local",
                                (total_h as f64) / (profs as f64),
                                "horas_por_profissional",
                            ));
                        }
                    }
                    if !c.equipes_hashes.is_empty() || equipe_idx.is_some() {
                        metrics.push((
                            "cnes_equipes_esf",
                            c.equipes_hashes.len() as f64,
                            "equipes",
                        ));
                    }
                    if rows_read_equipamentos > 0 {
                        metrics.push((
                            "cnes_equipamentos_respiradores_sus",
                            c.equip_respiradores_sus as f64,
                            "equipamentos",
                        ));
                        metrics.push((
                            "cnes_equipamentos_tomografos_sus",
                            c.equip_tomografos_sus as f64,
                            "equipamentos",
                        ));
                        metrics.push((
                            "cnes_equipamentos_dialise_sus",
                            c.equip_dialise_sus as f64,
                            "equipamentos",
                        ));
                    }
                    for (key, val, unit) in metrics {
                        let Some(scaled) = crate::common::checked_scale_metric_x10000(val) else {
                            continue;
                        };
                        tx.execute(
                            ind_sql,
                            &[
                                SqlParam::from(mun.id.as_str()),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(ref_year),
                                SqlParam::from(source_url),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                    let meta = ProvenanceMeta {
                        source_total_records: Some(fac_count as i64),
                        is_truncated: false,
                        reference_period: ref_period.as_deref(),
                        is_provisional: false,
                        budget_basis: None,
                    };
                    upsert_data_provenance_with_meta_db(
                        tx,
                        &mun.id,
                        "B",
                        "cnes_datasus",
                        "CNES/DataSUS — Base Nacional Bulk (Estabelecimentos, Leitos e Profissionais SUS)",
                        "ingested",
                        Some(ref_year),
                        fac_count as i64,
                        Some(source_url),
                        Some(payload_sha256),
                        &format!(
                            "{fac_count} estabelecimentos públicos/filantrópicos/privados SUS ({} privados conveniados), {} leitos SUS ({} UTI SUS; {} UTI total), {} profissionais vinculados ingeridos integralmente (sem truncamento).",
                            c.privados_sus_conveniados,
                            c.leitos_sus,
                            leitos_uti_sus,
                            c.leitos_uti_total,
                            c.profissionais_hashes.len()
                        ),
                        &now,
                        &meta,
                    )?;
                } else {
                    let meta = ProvenanceMeta {
                        source_total_records: Some(0),
                        is_truncated: false,
                        reference_period: ref_period.as_deref(),
                        is_provisional: false,
                        budget_basis: None,
                    };
                    upsert_data_provenance_with_meta_db(
                        tx,
                        &mun.id,
                        "B",
                        "cnes_datasus",
                        "CNES/DataSUS — Base Nacional Bulk (Estabelecimentos, Leitos e Profissionais SUS)",
                        "measured_zero",
                        Some(ref_year),
                        0,
                        Some(source_url),
                        Some(payload_sha256),
                        "Base nacional CNES/DataSUS processada integralmente com 0 estabelecimentos públicos SUS ativos neste município (zero medido).",
                        &now,
                        &meta,
                    )?;
                }
            }
            Ok(())
        })?;
    }

    Ok(CnesBulkReport {
        source_url: source_url.to_owned(),
        cache_path: Some(zip_path.display().to_string()),
        payload_sha256: Some(payload_sha256.to_owned()),
        reference_year: ref_year,
        rows_read_estabelecimentos,
        rows_read_leitos,
        rows_read_carga_horaria,
        rows_read_equipamentos,
        municipalities_ingested,
        facilities_upserted,
        indicators_upserted,
        total_leitos_sus,
        total_leitos_uti: total_leitos_uti_sus,
        total_leitos_uti_sus,
        total_leitos_uti_total,
        private_sus_facilities_ingested,
        private_2xxx_excluded,
    })
}

/// Sincroniza a base nacional bulk do CNES/DataSUS (`ftp://ftp.datasus.gov.br/cnes/BASE_DE_DADOS_CNES_*.ZIP`)
/// em streaming para 100% dos estabelecimentos públicos SUS, leitos (incluindo UTI) e profissionais.
pub async fn sync_cnes_bulk_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CnesBulkReport> {
    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_cache_dir, "cnes");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache CNES: {e}")))?;

    let mut cached_zip = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                && is_valid_zip_file(p)
        })
        .max_by_key(|p| {
            (
                p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_owned(),
                p.metadata().map(|m| m.len()).unwrap_or(0),
            )
        });

    let mut source_url = format!("{CNES_FTP_DIR_URL}{CNES_DEFAULT_BULK_ZIP}");
    if cached_zip.is_none() && online {
        if let Ok(entries) = list_ftp_dir_curl(CNES_FTP_DIR_URL)
            && let Some(latest) = entries
                .into_iter()
                .filter(|n| {
                    let up = n.to_ascii_uppercase();
                    up.starts_with("BASE_DE_DADOS_CNES_") && up.ends_with(".ZIP")
                })
                .max()
        {
            source_url = format!("{CNES_FTP_DIR_URL}{latest}");
        }
        let fname = source_url.rsplit('/').next().unwrap_or(CNES_DEFAULT_BULK_ZIP);
        let dest = cache_dir.join(fname);
        let _sha = stream_download_ftp_curl(&source_url, &dest)
            .map_err(StoreError::BadRequest)?;
        if !is_valid_zip_file(&dest) {
            let _ = std::fs::remove_file(&dest);
            return Err(StoreError::BadRequest(format!(
                "Arquivo CNES baixado de {source_url} não é um ZIP válido."
            )));
        }
        cached_zip = Some(dest);
    }

    let Some(zip_path) = cached_zip else {
        return Err(StoreError::BadRequest(format!(
            "Nenhum ZIP CNES encontrado em {} (execute com --online para baixar de {CNES_FTP_DIR_URL}).",
            cache_dir.display()
        )));
    };

    let sha = sha256_file(&zip_path)?;
    ingest_cnes_bulk_zip_db(db, &zip_path, &targets, &sha, &source_url)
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

    #[test]
    fn parses_cnes_datasus_services_list_and_detail() {
        let list_json = br#"[
            {
                "id": "2611600001",
                "cnes": "0001234",
                "noFantasia": "UBS BOA VISTA",
                "noEmpresarial": "PREFEITURA MUNICIPAL DO RECIFE",
                "natJuridica": "1",
                "atendeSus": "S",
                "coEsferaAdministrativa": "1",
                "gestao": "M"
            },
            {
                "id": "2611609999",
                "cnes": "9999999",
                "noFantasia": "CLINICA PRIVADA EXEMPLO",
                "natJuridica": "2",
                "atendeSus": "N"
            }
        ]"#;
        let mut details = HashMap::new();
        details.insert(
            String::from("2611600001"),
            br#"{
                "coTipoEstabelecimento": "02",
                "dsTpUnidade": "CENTRO DE SAUDE/UNIDADE BASICA",
                "noLogradouro": "RUA DA AURORA",
                "nuEndereco": "100",
                "bairro": "BOA VISTA",
                "nuLatitude": "-8.0605",
                "nuLongitude": "-34.8781"
            }"#
            .to_vec(),
        );
        let out = parse_cnes_services_payload(
            list_json,
            &details,
            "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
        );
        match out {
            OfficialFetchOutcome::Ingested { items, .. } => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].cnes_code, "0001234");
                assert_eq!(items[0].facility_type, "ubs");
                assert_eq!(items[0].managing_sphere, "municipal");
                assert_eq!(items[0].neighborhood.as_deref(), Some("Boa Vista"));
                assert!(items[0].lat.is_some());
            }
            other => panic!("expected Ingested, got {other:?}"),
        }
    }

    #[test]
    fn persist_cnes_allows_null_authority_without_fk_failure_on_inactive_municipality() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-caruaru', NULL, 'municipality', 'Caruaru', '2604106', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let b_idx = BairroIndex::load_for_municipalities_db(&db, &["br-pe-caruaru"]).expect("idx");
        let facilities = vec![
            CnesFacility {
                cnes_code: String::from("1112223"),
                name: String::from("UBS Centro"),
                facility_type: "ubs",
                managing_sphere: "municipal",
                address: String::from("Rua Principal"),
                neighborhood: None,
                lat: Some(-8.28),
                lon: Some(-35.97),
            },
            CnesFacility {
                cnes_code: String::from("4445556"),
                name: String::from("Hospital Regional"),
                facility_type: "hospital_or_upa",
                managing_sphere: "state",
                address: String::from("Av Estadual"),
                neighborhood: None,
                lat: Some(-8.29),
                lon: Some(-35.98),
            },
        ];

        let inserted = db
            .in_transaction(|tx| {
                persist_cnes_facilities_db(
                    tx,
                    "br-pe-caruaru",
                    "PE",
                    "Caruaru",
                    Some(-8.28),
                    Some(-35.97),
                    &facilities,
                    &b_idx,
                    "2026-12-05T00:00:00Z",
                )
            })
            .expect("persist without FK failure");
        assert_eq!(inserted, 2);
    }

    #[tokio::test]
    async fn sync_cnes_bulk_parses_estabelecimento_leitos_and_profissionais() {
        use std::io::Write;
        use crate::connectors::test_helpers::setup_axis_b_test_db;
        use capiba_store::db::open_connection;

        let (base, db_path) = setup_axis_b_test_db("cnes_bulk");
        let raw_dir = base.join("raw");
        let cnes_dir = raw_dir.join("cnes");
        std::fs::create_dir_all(&cnes_dir).expect("mkdir");

        let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
        {
            let f = File::create(&zip_path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();

            zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;NO_LOGRADOURO;NU_ENDERECO;NO_BAIRRO;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
                  2611600001;0001111;261160;HOSPITAL DA RESTAURACAO;SECRETARIA ESTADUAL DE SAUDE;AV GOV AGAMENON;10;DERBY;05;1023;2;E;-8.05;-34.89;\n\
                  2611600002;0002222;261160;UBS BOA VISTA;PREFEITURA DO RECIFE;RUA DA AURORA;50;BOA VISTA;02;1031;1;M;-8.06;-34.88;\n\
                  2611600003;0003333;261160;CLINICA PRIVADA X;PRIVADA LTDA;RUA X;1;CENTRO;36;2062;4;M;;;\n",
            ).unwrap();

            zw.start_file("rlEstabLeito202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;TP_LEITO;CO_LEITO;QT_EXIST;QT_SUS\n\
                  2611600001;1;01;120;120\n\
                  2611600001;3;74;20;20\n",
            ).unwrap();

            zw.start_file("tbCargaHorariaSus202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;CO_PROFISSIONAL_SUS;TP_SUS_NAO_SUS;CO_EQUIPE\n\
                  2611600001;PROF1;S;\n\
                  2611600001;PROF1;S;\n\
                  2611600002;PROF2;S;EQ1\n",
            ).unwrap();

            zw.finish().unwrap();
        }

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync bulk");
        assert_eq!(rep.facilities_upserted, 2);
        assert_eq!(rep.total_leitos_sus, 140);
        assert_eq!(rep.total_leitos_uti, 20);

        let conn = open_connection(&db_path).expect("conn");
        let (is_trunc, src_tot, ref_per): (i64, Option<i64>, Option<String>) = conn
            .query_row(
                "SELECT is_truncated, source_total_records, reference_period FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'cnes_datasus'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("prov");
        assert_eq!(is_trunc, 0);
        assert_eq!(src_tot, Some(2));
        assert_eq!(ref_per.as_deref(), Some("2026-10"));

        let profs: i64 = conn
            .query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'cnes_profissionais_sus'",
                [],
                |r| r.get(0),
            )
            .expect("profs");
        assert_eq!(profs, 20_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cnes_services_accepts_philanthropic_sus_3xxx_and_rejects_private_2xxx() {
        let list_json = br#"[
            {
                "id": "2611600101",
                "cnes": "0003101",
                "noFantasia": "SANTA CASA IMIP",
                "noEmpresarial": "FUNDACAO HOSPITALAR",
                "natJuridica": "3999",
                "atendeSus": "S"
            },
            {
                "id": "2611600102",
                "cnes": "0003102",
                "noFantasia": "HOSPITAL FILANTROPICO SEM SUS",
                "natJuridica": "3069",
                "atendeSus": "N"
            },
            {
                "id": "2611600103",
                "cnes": "0002103",
                "noFantasia": "HOSPITAL PRIVADO LUCRATIVO",
                "natJuridica": "2062",
                "atendeSus": "S"
            }
        ]"#;
        let mut details = HashMap::new();
        details.insert(
            String::from("2611600101"),
            br#"{"coTipoEstabelecimento":"05","dsTpUnidade":"HOSPITAL GERAL"}"#.to_vec(),
        );
        let out = parse_cnes_services_payload(
            list_json,
            &details,
            "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
        );
        match out {
            OfficialFetchOutcome::Ingested { items, .. } => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].cnes_code, "0003101");
                assert_eq!(items[0].managing_sphere, "community_nonprofit");
                assert_eq!(items[0].facility_type, "hospital_or_upa");
            }
            other => panic!("expected Ingested philanthropic SUS, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cnes_bulk_admits_3xxx_sus_splits_uti_sus_vs_total_and_extracts_carga_and_equip() {
        use std::io::Write;
        use crate::connectors::test_helpers::setup_axis_b_test_db;
        use capiba_store::db::open_connection;

        let (base, db_path) = setup_axis_b_test_db("cnes_bulk_philanthropic_uti");
        let raw_dir = base.join("raw");
        let cnes_dir = raw_dir.join("cnes");
        std::fs::create_dir_all(&cnes_dir).expect("mkdir");

        let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
        {
            let f = File::create(&zip_path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();

            zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;NO_LOGRADOURO;NU_ENDERECO;NO_BAIRRO;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
                  2611600001;0001111;261160;HOSPITAL PUBLICO;SECRETARIA ESTADUAL;AV A;10;DERBY;05;1023;2;E;-8.05;-34.89;\n\
                  2611600002;0002222;261160;SANTA CASA IMIP;ASSOCIACAO FILANTROPICA;AV B;20;COELHOS;05;3999;4;M;-8.06;-34.88;\n\
                  2611600003;0003333;261160;INSTITUICAO SEM SUS;FUNDACAO PRIVADA;AV C;30;CENTRO;05;3069;4;M;;;\n\
                  2611600004;0004444;261160;HOSPITAL PRIVADO;EMPRESA SA;AV D;40;BOA VIAGEM;05;2054;1;M;;;\n\
                  2611600005;0005555;261160;CONSULTORIO PRIVADO;CLINICA LTDA;AV E;50;CENTRO;22;2062;4;M;;;\n",
            )
            .unwrap();

            zw.start_file("rlEstabLeito202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;TP_LEITO;CO_LEITO;QT_EXIST;QT_SUS\n\
                  2611600001;1;01;50;50\n\
                  2611600001;3;74;20;10\n\
                  2611600002;3;77;15;12\n\
                  2611600002;3;80;10;8\n\
                  2611600004;3;74;30;5\n",
            )
            .unwrap();

            zw.start_file("tbCargaHorariaSus202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;CO_PROFISSIONAL_SUS;TP_SUS_NAO_SUS;CO_EQUIPE;QT_CARGA_HORARIA_AMBULATORIAL;QT_CARGA_HORARIA_HOSPITALAR\n\
                  2611600001;PROF1;S;;20;40\n\
                  2611600002;PROF2;S;;10;30\n\
                  2611600003;PROF3;N;;15;0\n\
                  2611600004;PROF4;S;;40;40\n\
                  2611600005;PROF5;S;;10;0\n",
            )
            .unwrap();

            zw.start_file("tbEquipamento202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_EQUIPAMENTO;DS_EQUIPAMENTO\n\
                  65;RESPIRADOR/VENTILADOR\n\
                  03;TOMOGRAFO COMPUTADORIZADO\n\
                  83;APARELHO DE HEMODIALISE\n",
            )
            .unwrap();

            zw.start_file("rlEstabEquipamento202610.csv", opts).unwrap();
            zw.write_all(
                b"CO_UNIDADE;CO_EQUIPAMENTO;QT_EXISTENTE;QT_USO;IND_SUS\n\
                  2611600001;65;12;10;1\n\
                  2611600002;03;2;2;1\n\
                  2611600002;83;8;6;1\n\
                  2611600002;65;5;4;0\n",
            )
            .unwrap();

            zw.finish().unwrap();
        }

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync bulk");
        // 2611600001 (público 1023), 2611600002 (filantrópico 3999 com SUS) e 2611600004 (privado 2054 com QT_SUS=5 UTI) entram;
        // 3069 sem SUS e 2611600005 (2062 consultório isolado tp_unidade=22) ficam de fora.
        assert_eq!(rep.facilities_upserted, 3);
        assert_eq!(rep.private_sus_facilities_ingested, 1);
        assert_eq!(rep.private_2xxx_excluded, 1);
        // leitos_sus = 50 + 10 + 12 + 8 + 5 = 85; leitos_uti_sus = 10 + 12 + 8 + 5 = 35; leitos_uti_total = 20 + 15 + 10 + 30 = 75
        assert_eq!(rep.total_leitos_sus, 85);
        assert_eq!(rep.total_leitos_uti_sus, 35);
        assert_eq!(rep.total_leitos_uti_total, 75);
        assert_eq!(rep.total_leitos_uti, 35);
        assert!(rep.total_leitos_uti_sus <= rep.total_leitos_sus);

        let conn = open_connection(&db_path).expect("conn");
        let imip_sphere: String = conn
            .query_row(
                "SELECT managing_sphere FROM public_facilities WHERE external_id = '0002222'",
                [],
                |r| r.get(0),
            )
            .expect("imip sphere");
        assert_eq!(imip_sphere, "community_nonprofit");

        let (priv_sphere, priv_meta_raw): (String, String) = conn
            .query_row(
                "SELECT managing_sphere, metadata_json FROM public_facilities WHERE external_id = '0004444'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("0004444");
        assert_eq!(priv_sphere, "community_nonprofit");
        let priv_meta: Value = serde_json::from_str(&priv_meta_raw).unwrap();
        assert_eq!(priv_meta["cnes_sphere_detail"], "private_sus_contracted");
        assert_eq!(priv_meta["private_sus_contracted"], true);

        let detail: String = conn
            .query_row(
                "SELECT detail FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'cnes_datasus'",
                [],
                |r| r.get(0),
            )
            .expect("prov detail");
        assert!(
            detail.contains("85 leitos SUS (35 UTI SUS; 75 UTI total)"),
            "unexpected provenance detail: {detail}"
        );

        let get_metric = |k: &str| -> i64 {
            conn.query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
                [k],
                |r| r.get(0),
            )
            .unwrap_or_else(|e| panic!("missing metric {k}: {e}"))
        };
        assert_eq!(get_metric("cnes_leitos_uti_sus"), 350_000);
        assert_eq!(get_metric("cnes_leitos_uti_total"), 750_000);
        assert_eq!(get_metric("cnes_leitos_uti_adulto_sus"), 150_000);
        assert_eq!(get_metric("cnes_leitos_uti_pediatrico_sus"), 120_000);
        assert_eq!(get_metric("cnes_leitos_uti_neonatal_sus"), 80_000);
        assert_eq!(get_metric("cnes_carga_horaria_amb_h"), 700_000); // 20 + 10 + 40 = 70h
        assert_eq!(get_metric("cnes_carga_horaria_hosp_h"), 1_100_000); // 40 + 30 + 40 = 110h
        assert_eq!(get_metric("cnes_equipamentos_respiradores_sus"), 100_000); // 10 (IND_SUS=0 excluded)
        assert_eq!(get_metric("cnes_equipamentos_tomografos_sus"), 20_000);
        assert_eq!(get_metric("cnes_equipamentos_dialise_sus"), 60_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn cnes_bulk_parses_rl_estab_complementar_with_trimmed_co_tipo_leito_and_3xxx_prescan() {
        use std::io::Write;
        use crate::connectors::test_helpers::setup_axis_b_test_db;
        use capiba_store::db::open_connection;

        let (base, db_path) = setup_axis_b_test_db("cnes_bulk_complementar");
        let raw_dir = base.join("raw");
        let cnes_dir = raw_dir.join("cnes");
        std::fs::create_dir_all(&cnes_dir).expect("mkdir");

        let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
        {
            let f = File::create(&zip_path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();

            zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
            zw.write_all(
                b"\"CO_UNIDADE\";\"CO_CNES\";\"CO_MUNICIPIO_GESTOR\";\"NO_FANTASIA\";\"NO_RAZAO_SOCIAL\";\"NO_LOGRADOURO\";\"NU_ENDERECO\";\"NO_BAIRRO\";\"TP_UNIDADE\";\"CO_NATUREZA_JUR\";\"CO_ESFERA_ADMINISTRATIVA\";\"TP_GESTAO\";\"NU_LATITUDE\";\"NU_LONGITUDE\";\"CO_MOTIVO_DESAB\"\n\
                  \"2611600001\";\"0001111\";\"261160\";\"HOSPITAL PUBLICO\";\"SECRETARIA ESTADUAL\";\"AV A\";\"10\";\"DERBY\";\"05\";\"1023\";\"2\";\"E\";\"-8.05\";\"-34.89\";\"\"\n\
                  \"2611600002\";\"0002222\";\"261160\";\"SANTA CASA COMPLEMENTAR\";\"ASSOCIACAO FILANTROPICA\";\"AV B\";\"20\";\"COELHOS\";\"05\";\"3999\";\"4\";\"M\";\"-8.06\";\"-34.88\";\"\"\n\
                  \"2611600003\";\"0003333\";\"261160\";\"PRIVADA SEM SUS\";\"EMPRESA LTDA\";\"AV C\";\"30\";\"CENTRO\";\"05\";\"2062\";\"4\";\"M\";\"\";\"\";\"\"\n",
            )
            .unwrap();

            // Layout real do CNES 202610: rlEstabComplementar202610.csv com CO_TIPO_LEITO="3 "
            zw.start_file("rlEstabComplementar202610.csv", opts).unwrap();
            zw.write_all(
                b"\"CO_UNIDADE\";\"CO_LEITO\";\"CO_TIPO_LEITO\";\"TP_LEITO\";\"QT_EXIST\";\"QT_CONTR\";\"QT_SUS\"\n\
                  \"2611600001\";\"01\";\"1 \";\"\";\"40\";\"0\";\"40\"\n\
                  \"2611600001\";\"74\";\"3 \";\"\";\"16\";\"0\";\"10\"\n\
                  \"2611600002\";\"77\";\"3 \";\"\";\"12\";\"0\";\"8\"\n\
                  \"2611600002\";\"80\";\"3 \";\"\";\"10\";\"0\";\"6\"\n\
                  \"2611600002\";\"99\";\"3 \";\"\";\"5\";\"0\";\"4\"\n\
                  \"2611600003\";\"74\";\"3 \";\"\";\"20\";\"0\";\"2\"\n",
            )
            .unwrap();

            zw.finish().unwrap();
        }

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync bulk");
        // 2611600003 (privado 2062 tp=05 com QT_SUS=2 UTI) é resgatado como private_sus_contracted
        assert_eq!(rep.facilities_upserted, 3);
        assert_eq!(rep.private_sus_facilities_ingested, 1);
        // 40 + 10 + 8 + 6 + 4 + 2 = 70 SUS beds; 10 + 8 + 6 + 4 + 2 = 30 UTI SUS beds; 16 + 12 + 10 + 5 + 20 = 63 UTI total
        assert_eq!(rep.total_leitos_sus, 70);
        assert_eq!(rep.total_leitos_uti_sus, 30);
        assert_eq!(rep.total_leitos_uti_total, 63);
        assert_eq!(rep.total_leitos_uti, 30);
        assert!(rep.total_leitos_uti_sus <= rep.total_leitos_sus);

        let conn = open_connection(&db_path).expect("conn");
        let get_metric = |k: &str| -> i64 {
            conn.query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
                [k],
                |r| r.get(0),
            )
            .unwrap_or_else(|e| panic!("missing metric {k}: {e}"))
        };
        assert_eq!(get_metric("cnes_leitos_total"), 1_030_000); // 40+16+12+10+5+20 = 103
        assert_eq!(get_metric("cnes_leitos_sus"), 700_000);
        assert_eq!(get_metric("cnes_leitos_uti_sus"), 300_000);
        assert_eq!(get_metric("cnes_leitos_uti_total"), 630_000);
        assert_eq!(get_metric("cnes_leitos_uti_adulto_sus"), 120_000);
        assert_eq!(get_metric("cnes_leitos_uti_pediatrico_sus"), 80_000);
        assert_eq!(get_metric("cnes_leitos_uti_neonatal_sus"), 60_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cnes_online_flags_truncation_above_250_and_maps_indigenous_and_parto_codes_uniformly() {
        // 1) Online & bulk uniform classification for 71/72/74 -> ubs and 61/62 -> hospital_or_upa
        for code in [71, 72, 74] {
            assert_eq!(classify_cnes_unit_type(code, None, "UNIDADE"), Some("ubs"));
            assert_eq!(classify_cnes_bulk_facility_type(code, "UNIDADE"), "ubs");
        }
        for code in [61, 62] {
            assert_eq!(
                classify_cnes_unit_type(code, None, "UNIDADE"),
                Some("hospital_or_upa")
            );
            assert_eq!(
                classify_cnes_bulk_facility_type(code, "UNIDADE"),
                "hospital_or_upa"
            );
        }

        // Fallback API (`apidadosabertos`) also maps 71/72/74 and 61/62
        let api_payload = br#"{"estabelecimentos":[
            {"codigo_cnes":"71001","codigo_tipo_unidade":71,"nome_fantasia":"POLO INDIGENA","descricao_esfera_administrativa":"FEDERAL"},
            {"codigo_cnes":"61001","codigo_tipo_unidade":61,"nome_fantasia":"CENTRO PARTO NORMAL","descricao_esfera_administrativa":"MUNICIPAL"},
            {"codigo_cnes":"62001","codigo_tipo_unidade":62,"nome_fantasia":"HOSPITAL DIA","descricao_esfera_administrativa":"ESTADUAL"}
        ]}"#;
        let api_out = parse_cnes_responses(&[api_payload.as_slice()], "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos");
        match api_out {
            OfficialFetchOutcome::Ingested { items, .. } => {
                assert_eq!(items.len(), 3);
                assert_eq!(items[0].facility_type, "ubs");
                assert_eq!(items[1].facility_type, "hospital_or_upa");
                assert_eq!(items[2].facility_type, "hospital_or_upa");
            }
            other => panic!("expected Ingested, got {other:?}"),
        }

        // 2) Online truncation (> 250 public candidates -> is_truncated = true and real source_total_records)
        let mut arr = Vec::new();
        let mut details = HashMap::new();
        for i in 0..255_usize {
            let id = format!("261160{:04}", i + 1);
            let cnes = format!("{:07}", i + 1);
            arr.push(json!({
                "id": id,
                "cnes": cnes,
                "noFantasia": format!("UBS UNIDADE {i}"),
                "natJuridica": "1031",
                "atendeSus": "S",
                "coEsferaAdministrativa": "1"
            }));
            if i < MAX_CNES_DETAIL_REQUESTS_PER_CITY {
                details.insert(
                    id,
                    serde_json::to_vec(&json!({
                        "coTipoEstabelecimento": if i == 0 { "72" } else { "02" }
                    }))
                    .unwrap(),
                );
            }
        }
        let list_bytes = serde_json::to_vec(&arr).unwrap();
        let res = parse_cnes_services_payload_with_meta(
            &list_bytes,
            &details,
            "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
            None,
        );
        assert!(res.is_truncated);
        assert_eq!(res.source_total_records, Some(255));
        assert!(matches!(res.outcome, OfficialFetchOutcome::Ingested { .. }));
    }

    #[tokio::test]
    async fn cnes_bulk_prioritizes_co_municipio_over_gestor_and_flags_tp_gestao_e_divergence() {
        use std::io::Write;
        use crate::connectors::test_helpers::setup_axis_b_test_db;
        use capiba_store::db::open_connection;

        let (base, db_path) = setup_axis_b_test_db("cnes_co_mun_prio");
        let raw_dir = base.join("raw");
        let cnes_dir = raw_dir.join("cnes");
        std::fs::create_dir_all(&cnes_dir).expect("mkdir");

        {
            let conn = open_connection(&db_path).expect("conn");
            // Garante coordenadas conhecidas para Recife (-8.05, -34.89) e Caruaru (-8.28, -35.97, >100km de Recife)
            conn.execute(
                "UPDATE territories SET centroid_lat = -8.05, centroid_lon = -34.89 WHERE id = 'br-pe-recife'",
                [],
            )
            .expect("upd recife");
            conn.execute(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, created_at)
                 VALUES ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', -8.28, -35.97, '2026-01-01T00:00:00Z')",
                [],
            )
            .expect("ins caruaru");
        }

        let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
        {
            let f = File::create(&zip_path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
            // 0009001 tem CO_MUNICIPIO=260410 (Caruaru) e CO_MUNICIPIO_GESTOR=261160 (Recife), TP_GESTAO=E
            // 0009002 omite CO_MUNICIPIO, cai no fallback CO_MUNICIPIO_GESTOR=261160 (Recife), mas lat/lon está em Caruaru (-8.28, -35.97) sob TP_GESTAO=E -> flag de divergência
            // 0009003 usa CODUFMUN=260410 e TP_UNIDADE=71 (Saúde Indígena -> ubs)
            zw.write_all(
                b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO;CODUFMUN;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
                  2604100001;0009001;260410;;261160;HOSPITAL REGIONAL DO AGRESTE;SES PE;05;1023;2;E;-8.28;-35.97;\n\
                  2611600002;0009002;;;261160;HOSPITAL ESTADUAL SEM CO_MUN;SES PE;62;1023;2;E;-8.28;-35.97;\n\
                  2604100003;0009003;;260410;261160;POLO BASE INDIGENA;SESAI;71;1015;3;M;-8.29;-35.96;\n",
            )
            .unwrap();
            zw.finish().unwrap();
        }

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync bulk");
        assert_eq!(rep.facilities_upserted, 3);

        let conn = open_connection(&db_path).expect("conn");
        let (tid1, meta1_raw): (String, String) = conn
            .query_row(
                "SELECT territory_id, metadata_json FROM public_facilities WHERE external_id = '0009001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("0009001");
        assert_eq!(tid1, "br-pe-caruaru");
        let meta1: Value = serde_json::from_str(&meta1_raw).unwrap();
        assert_eq!(meta1["gestor_location_divergence"], true);

        let (tid2, ftype2, meta2_raw): (String, String, String) = conn
            .query_row(
                "SELECT territory_id, facility_type, metadata_json FROM public_facilities WHERE external_id = '0009002'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("0009002");
        assert_eq!(tid2, "br-pe-recife");
        assert_eq!(ftype2, "hospital_or_upa");
        let meta2: Value = serde_json::from_str(&meta2_raw).unwrap();
        assert_eq!(meta2["gestor_location_divergence"], true);
        assert_eq!(meta2["resolved_via_gestor_fallback"], true);

        let (tid3, ftype3): (String, String) = conn
            .query_row(
                "SELECT territory_id, facility_type FROM public_facilities WHERE external_id = '0009003'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("0009003");
        assert_eq!(tid3, "br-pe-caruaru");
        assert_eq!(ftype3, "ubs");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cnes_private_2xxx_gate_anti_sentinel_and_samu_192() {
        assert_eq!(
            infer_bulk_cnes_sphere("2062", "", "M", "HOSPITAL PRIVADO SUS", true, false, 5, "hospital_or_upa"),
            Some(("community_nonprofit", true))
        );
        assert_eq!(
            infer_bulk_cnes_sphere("2062", "", "M", "HOSPITAL PRIVADO CARGA", false, true, 5, "hospital_or_upa"),
            Some(("community_nonprofit", true))
        );
        assert_eq!(
            infer_bulk_cnes_sphere("2062", "", "M", "CONSULTORIO ISOLADO", true, true, 22, "other"),
            None
        );
        assert_eq!(
            infer_bulk_cnes_sphere("2062", "", "M", "CLINICA PRIVADA SEM SUS", false, false, 5, "hospital_or_upa"),
            None
        );
        assert_eq!(
            infer_bulk_cnes_sphere("2062", "", "M", "POSTO PRIVADO", true, true, 2, "ubs"),
            None
        );
        assert!(!is_valid_cnes_id(""));
        assert!(!is_valid_cnes_id("0000000"));
        assert!(!is_valid_cnes_id("999999999"));
        assert!(!is_valid_cnes_id("NAO INFORMADO"));
        assert!(is_valid_cnes_id("1234567890"));
    }
}

