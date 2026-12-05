//! Conector Oficial CNES / DataSUS (Eixo B — Rede Física Pública do SUS:
//! UBS, CAPS, UPAs e Hospitais via `cnes.datasus.gov.br/services/estabelecimentos`
//! com fallback para `apidadosabertos.saude.gov.br`).

use std::collections::{BTreeSet, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::bairro_match::{
    BairroIndex, find_managing_authority_for_domain_db, resolve_target_municipalities_db, slugify,
};
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};

const CNES_SERVICES_BASE: &str = "https://cnes.datasus.gov.br/services/estabelecimentos";
const CNES_SERVICES_REFERER: &str = "https://cnes.datasus.gov.br/pages/estabelecimentos/consulta.jsp";
const CNES_BASE: &str = "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos";
const MAX_PUBLIC_FACILITIES_PER_CITY: usize = 60;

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

use crate::common::bairro_match::title_case_pt;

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
        1 | 2 | 4 | 15 | 32 => return Some("ubs"),
        5 | 7 | 20 | 21 | 73 => return Some("hospital_or_upa"),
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
    let atende_sus = json_str_or_num(item.get("atendeSus")).unwrap_or_default().to_uppercase();
    // Aceita administração pública (natJuridica == "1") ou entidade sem fins lucrativos SUS
    if nat != "1" && !(atende_sus == "S" && nat.starts_with('1')) {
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

/// Faz o parsing da lista do serviço oficial `cnes.datasus.gov.br/services/estabelecimentos?municipio={ibge6}`
/// combinada com os detalhes por `id` (`/services/estabelecimentos/{id}`).
pub(crate) fn parse_cnes_services_payload(
    list_bytes: &[u8],
    details_by_id: &HashMap<String, Vec<u8>>,
    source_url: &str,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(list_bytes) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: source_url.to_owned(),
            detail: String::from("JSON inválido na resposta CNES DataSUS."),
        };
    };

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
        if out.len() >= MAX_PUBLIC_FACILITIES_PER_CITY {
            break;
        }
    }

    let hash = sha256_hex(&combined_bytes);
    if out.is_empty() {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2025),
            source_url: source_url.to_owned(),
            payload_sha256: hash,
            detail: String::from(
                "Consulta CNES/DataSUS (/services/estabelecimentos) retornou HTTP 200 com 0 estabelecimentos públicos SUS próprios (zero medido).",
            ),
        };
    }

    let cnt = out.len();
    OfficialFetchOutcome::Ingested {
        items: out,
        reference_year: Some(2025),
        source_url: source_url.to_owned(),
        payload_sha256: hash,
        detail: format!(
            "{cnt} estabelecimentos públicos reais do SUS (UBS/CAPS/UPA/Hospital) ingeridos via CNES/DataSUS."
        ),
    }
}

async fn fetch_cnes_via_datasus_services(
    client: &reqwest::Client,
    ibge6: &str,
) -> Option<OfficialFetchOutcome<Vec<CnesFacility>>> {
    let list_url = format!("{CNES_SERVICES_BASE}?municipio={ibge6}");
    let headers = [("Referer", CNES_SERVICES_REFERER), ("Accept", "application/json")];
    let (status, list_bytes) = get_bytes_with_retry(client, &list_url, &headers, 2).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let Value::Array(items) = serde_json::from_slice::<Value>(&list_bytes).ok()? else {
        return None;
    };

    // Seleciona até 60 estabelecimentos públicos SUS prioritários para buscar detalhe (endereço/tipo/coord)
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
    public_ids.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    public_ids.truncate(MAX_PUBLIC_FACILITIES_PER_CITY);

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

    Some(parse_cnes_services_payload(&list_bytes, &details_by_id, &list_url))
}

/// Busca estabelecimentos públicos reais do SUS (UBS, CAPS, UPA, Hospitais) no CNES/DataSUS,
/// utilizando `cnes.datasus.gov.br/services/estabelecimentos` como primário e `apidadosabertos` como fallback.
pub async fn fetch_cnes_public_facilities(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<CnesFacility>> {
    let ibge6 = if ibge_code.len() >= 6 {
        &ibge_code[..6]
    } else {
        ibge_code
    };
    let primary_url = format!("{CNES_SERVICES_BASE}?municipio={ibge6}");
    let summary_url = format!("{CNES_BASE}?codigo_municipio={ibge6}&codigo_tipo_unidade=2,70,73,5");
    if !online || ibge_code.len() < 6 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: primary_url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    let Ok(client) = build_http_client(18) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: primary_url,
            detail: String::from("Falha ao inicializar cliente HTTP CNES."),
        };
    };

    if let Some(outcome) = fetch_cnes_via_datasus_services(&client, ibge6).await
        && !matches!(outcome, OfficialFetchOutcome::SourceUnavailable { .. })
    {
        return outcome;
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
        let meta_json = json!({"cnes": cf.cnes_code, "official": true}).to_string();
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
        let outcome = fetch_cnes_public_facilities(&mun.ibge7, online).await;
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
            record_outcome_provenance_db(
                tx,
                &mun.id,
                "B",
                "cnes_datasus",
                "Ministério da Saúde — CNES/DataSUS (Estabelecimentos Públicos SUS)",
                &outcome,
                |v| v.len() as i64,
                &now,
            )?;
            Ok(())
        })?;
        if online {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    }

    Ok(report)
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
}

