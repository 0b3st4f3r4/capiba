//! Online CNES / DataSUS API fetcher (`cnes.datasus.gov.br/services/estabelecimentos`
//! with `apidadosabertos.saude.gov.br` fallback) and batch synchronization.

use std::collections::{BTreeSet, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;
use capiba_store::territory_repo::ProvenanceMeta;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::neighborhood_match::{
    BairroIndex, resolve_target_municipalities_db, title_case_pt,
};
use crate::common::provenance::{
    OfficialFetchOutcome, record_outcome_provenance_with_meta_db,
};

use super::{
    CnesFacility, classify_cnes_unit_type, format_cnes_address, persist_cnes_facilities_db,
};

const CNES_SERVICES_BASE: &str = "https://cnes.datasus.gov.br/services/estabelecimentos";
const CNES_SERVICES_REFERER: &str = "https://cnes.datasus.gov.br/pages/estabelecimentos/consulta.jsp";
const CNES_BASE: &str = "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos";
/// Explicit HTTP detail request cap per municipality on CNES/DataSUS (remaining public units
/// from the municipal catalog are still ingested from the base list, and any residual truncation
/// is flagged in `territory_data_provenance.is_truncated`).
pub(super) const MAX_CNES_DETAIL_REQUESTS_PER_CITY: usize = 250;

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

fn infer_cnes_services_sphere(item: &Value, detail: Option<&Value>) -> Option<&'static str> {
    let nat = json_str_or_num(item.get("natJuridica"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("natJuridica"))))
        .unwrap_or_default();
    let nat_digits = digits_only(&nat);
    let atende_sus = json_str_or_num(item.get("atendeSus"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("atendeSus"))))
        .unwrap_or_default()
        .to_uppercase();
    // Accept philanthropic/non-profit entities (CONCLA 3xxx or group "3") contracted with SUS
    if nat_digits.starts_with('3') {
        return (atende_sus == "S").then_some("community_nonprofit");
    }
    // Accept public administration (natJuridica == "1" or 1xxx with atendeSus == "S")
    if nat_digits != "1" && !(atende_sus == "S" && nat_digits.starts_with('1')) {
        return None;
    }
    let esfera = json_str_or_num(item.get("coEsferaAdministrativa"))
        .or_else(|| detail.and_then(|d| json_str_or_num(d.get("coEsferaAdministrativa"))))
        .unwrap_or_default()
        .to_uppercase();
    let gestao = json_str_or_num(item.get("gestao"))
        .unwrap_or_default()
        .to_uppercase();
    let emp = normalize_pt_ascii(
        item.get("noEmpresarial")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if esfera == "1" || esfera == "M" || (esfera.is_empty() && gestao == "M") {
        Some("municipal")
    } else if esfera == "2"
        || esfera == "E"
        || (esfera.is_empty() && gestao == "E")
        || emp.contains("estado ")
        || emp.contains("secretaria estadual")
    {
        Some("state")
    } else if esfera == "3"
        || esfera == "F"
        || emp.contains("federal")
        || emp.contains("ebserh")
        || emp.contains("ministerio")
    {
        Some("federal")
    } else {
        Some("municipal")
    }
}

fn cnes_service_priority(name: &str) -> u8 {
    let norm = normalize_pt_ascii(name);
    if norm.contains("caps") || norm.contains("upa") || norm.contains("hospital") {
        0
    } else if norm.contains("ubs")
        || norm.contains("usf")
        || norm.contains("psf")
        || norm.contains("policlinica")
        || norm.contains("centro de saude")
    {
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

/// Parses the `cnes.datasus.gov.br/services/estabelecimentos?municipio={ibge6}` list payload
/// combined with per-`id` detail payloads (`/services/estabelecimentos/{id}`).
#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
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
        let Some(id_str) = json_str_or_num(it.get("id")) else {
            continue;
        };
        let detail_val: Option<Value> = details_by_id.get(&id_str).and_then(|b| {
            combined_bytes.extend_from_slice(b);
            serde_json::from_slice::<Value>(b).ok()
        });
        let Some(managing_sphere) = infer_cnes_services_sphere(it, detail_val.as_ref()) else {
            continue;
        };
        let Some(code) = json_str_or_num(it.get("cnes")) else {
            continue;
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

        let address = format_cnes_address(
            street,
            num,
            bairro.as_deref(),
            "Rede Pública SUS (CNES/DataSUS)",
        );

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

    // Fetch full details for up to `MAX_CNES_DETAIL_REQUESTS_PER_CITY` priority units;
    // flag `is_truncated = true` and real `source_total_records` whenever exceeded.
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

/// Fetches real SUS public health facilities (UBS, CAPS, UPA, Hospitals) from CNES/DataSUS,
/// using `cnes.datasus.gov.br/services/estabelecimentos` as primary and `apidadosabertos` as fallback.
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
    let summary_url =
        format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade=2,70,73,5");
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
        let u = format!(
            "{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade={tipo}&limit=25&offset=0"
        );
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

            let address =
                format_cnes_address(street, num, bairro.as_deref(), "Rede Pública SUS (CNES)");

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
            detail: String::from(
                "API CNES/DataSUS indisponível ou timeout nas consultas filtradas.",
            ),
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

/// Synchronizes SUS public facilities (`cnes.datasus.gov.br/services/estabelecimentos`)
/// in batch for active municipalities (or filtered by `--uf` / `--limit`).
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
