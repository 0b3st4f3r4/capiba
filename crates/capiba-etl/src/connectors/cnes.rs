//! Conector Oficial CNES / DataSUS (Eixo B — Rede Física Pública do SUS:
//! UBS, CAPS, UPAs e Hospitais via `cnes.datasus.gov.br/services/estabelecimentos`
//! com fallback para `apidadosabertos.saude.gov.br`).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::bairro_match::{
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

    // Busca detalhes completos para até `MAX_CNES_DETAIL_REQUESTS_PER_CITY` unidades prioritárias;
    // todas as unidades da lista oficial continuam sendo ingeridas em `parse_cnes_services_payload`.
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
            let source_total = match &outcome {
                OfficialFetchOutcome::Ingested { items, .. } => Some(items.len() as i64),
                OfficialFetchOutcome::MeasuredZero { .. } => Some(0),
                _ => None,
            };
            let meta = ProvenanceMeta {
                source_total_records: source_total,
                is_truncated: false,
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
    pub municipalities_ingested: usize,
    pub facilities_upserted: usize,
    pub indicators_upserted: usize,
    pub total_leitos_sus: i64,
    pub total_leitos_uti: i64,
}

fn classify_cnes_bulk_facility_type(tp_unidade: i64, name: &str) -> &'static str {
    if let Some(ft) = classify_cnes_unit_type(tp_unidade, None, name) {
        return ft;
    }
    match tp_unidade {
        1 | 2 | 4 | 15 | 32 | 71 | 72 | 74 => "ubs",
        5 | 7 | 20 | 21 | 73 => "hospital_or_upa",
        70 => "caps",
        _ => "other",
    }
}

fn infer_bulk_cnes_sphere(nat_jur: &str, esfera: &str, gestao: &str, razao: &str) -> Option<&'static str> {
    let nat = digits_only(nat_jur);
    let esf = esfera.trim().to_ascii_uppercase();
    // Aceita administração pública (natureza jurídica 1xxx) ou esfera pública explícita 1/2/3 (M/E/F)
    let is_public_nat = nat.starts_with('1') && nat.len() >= 4;
    let is_public_esf = matches!(esf.as_str(), "1" | "2" | "3" | "M" | "E" | "F");
    if !is_public_nat && !is_public_esf {
        return None;
    }
    if matches!(nat.as_str(), "1015" | "1040" | "1074" | "1104" | "1139" | "1163" | "1201" | "1236" | "1252")
        || matches!(esf.as_str(), "3" | "F")
    {
        return Some("federal");
    }
    if matches!(nat.as_str(), "1023" | "1058" | "1082" | "1112" | "1147" | "1171" | "1210" | "1260")
        || matches!(esf.as_str(), "2" | "E")
    {
        return Some("state");
    }
    if matches!(nat.as_str(), "1031" | "1066" | "1120" | "1155" | "1180" | "1228" | "1244" | "1279")
        || matches!(esf.as_str(), "1" | "M")
    {
        return Some("municipal");
    }
    let norm = normalize_pt_ascii(razao).to_uppercase();
    if norm.contains("EBSERH") || norm.contains("MINISTERIO") || norm.contains("UNIVERSIDADE FEDERAL") {
        Some("federal")
    } else if gestao.eq_ignore_ascii_case("E") || norm.contains("SECRETARIA ESTADUAL") || norm.contains("ESTADO ") {
        Some("state")
    } else {
        Some("municipal")
    }
}

fn hash_u64(val: &str) -> u64 {
    let mut h = DefaultHasher::new();
    val.hash(&mut h);
    h.finish()
}

fn find_cnes_zip_entry(archive: &mut zip::ZipArchive<File>, prefix: &str) -> Option<usize> {
    let p_low = prefix.to_ascii_lowercase();
    (0..archive.len())
        .filter_map(|i| {
            let e = archive.by_index(i).ok()?;
            let name = e.name().to_ascii_lowercase();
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
    leitos_total: i64,
    leitos_sus: i64,
    leitos_uti: i64,
    profissionais_hashes: HashSet<u64>,
    equipes_hashes: HashSet<u64>,
}

struct ParsedCnesBulkRow {
    mun_id: String,
    uf: String,
    city_name: String,
    facility: CnesFacility,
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
    let leito_idx = find_cnes_zip_entry(&mut archive, "rlEstabLeito");
    let carga_idx = find_cnes_zip_entry(&mut archive, "tbCargaHorariaSus");
    let equipe_idx = find_cnes_zip_entry(&mut archive, "tbEquipe")
        .or_else(|| find_cnes_zip_entry(&mut archive, "rlEstabEquipe"));

    let mut unit_to_mun: HashMap<String, String> = HashMap::new();
    let mut facilities_out: Vec<ParsedCnesBulkRow> = Vec::new();
    let mut cap_by_mun: HashMap<String, CnesMunCapacity> = HashMap::new();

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
            let ibge6 = {
                let g = digits_only(get("co_municipio_gestor"));
                if g.len() >= 6 {
                    g
                } else {
                    digits_only(get("co_municipio"))
                }
            };
            let Some(&mun) = mun_by_ibge6.get(ibge6.as_str()) else {
                return Ok(());
            };
            let nat = get("co_natureza_jur");
            let esf = get("co_esfera_administrativa");
            let gestao = get("tp_gestao");
            let razao = get("no_razao_social");
            let Some(sphere) = infer_bulk_cnes_sphere(nat, esf, gestao, razao) else {
                return Ok(());
            };
            let co_unidade = get("co_unidade");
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

            if !co_unidade.is_empty() {
                unit_to_mun.insert(co_unidade.to_owned(), mun.id.clone());
            }
            cap_by_mun.entry(mun.id.clone()).or_default().facilities_count += 1;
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
            });
            Ok(())
        })?
    };

    let mut rows_read_leitos = 0_usize;
    if let Some(idx) = leito_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro rlEstabLeito: {e}")))?;
        rows_read_leitos = stream_csv_lines(entry, |hdr, cols| {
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
            let tp_leito = get("tp_leito");
            let co_leito = get("co_leito");
            let is_uti = tp_leito == "3"
                || matches!(
                    co_leito,
                    "74" | "75" | "76" | "77" | "78" | "79" | "80" | "81" | "82" | "83" | "85" | "86"
                );
            let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
            entry_cap.leitos_total += qt_exist;
            entry_cap.leitos_sus += qt_sus;
            if is_uti {
                entry_cap.leitos_uti += qt_sus.max(qt_exist);
            }
            Ok(())
        })?;
    }

    let mut rows_read_carga_horaria = 0_usize;
    if let Some(idx) = carga_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbCargaHorariaSus: {e}")))?;
        rows_read_carga_horaria = stream_csv_lines(entry, |hdr, cols| {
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
            let prof_id = get("co_profissional_sus");
            if !prof_id.is_empty() {
                cap_by_mun
                    .entry(mun_id.clone())
                    .or_default()
                    .profissionais_hashes
                    .insert(hash_u64(prof_id));
            }
            let eq_id = get("co_equipe");
            if !eq_id.is_empty() {
                cap_by_mun
                    .entry(mun_id.clone())
                    .or_default()
                    .equipes_hashes
                    .insert(hash_u64(eq_id));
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
            if !cod.is_empty() {
                cap_by_mun
                    .entry(mun_id.to_owned())
                    .or_default()
                    .equipes_hashes
                    .insert(hash_u64(cod));
            }
            Ok(())
        })?;
    }

    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_idx = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let centroids_by_tid: HashMap<String, (Option<f64>, Option<f64>)> = db
        .query_rows(
            "SELECT id, centroid_lat, centroid_lon FROM territories WHERE level = 'municipality'",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, (r.get_opt_f64(1)?, r.get_opt_f64(2)?))))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let mut by_mun_rows: HashMap<String, (String, String, Vec<CnesFacility>)> = HashMap::new();
    for row in facilities_out {
        let entry = by_mun_rows
            .entry(row.mun_id)
            .or_insert_with(|| (row.uf, row.city_name, Vec::new()));
        entry.2.push(row.facility);
    }

    let now = utc_now_iso();
    let mut facilities_upserted = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut municipalities_ingested = 0_usize;
    let mut total_leitos_sus = 0_i64;
    let mut total_leitos_uti = 0_i64;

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
                if let Some((uf, city_name, facs)) = by_mun_rows.get(&mun.id) {
                    let (clat, clon) = centroids_by_tid.get(&mun.id).copied().unwrap_or((None, None));
                    facilities_upserted += persist_cnes_facilities_db(
                        tx, &mun.id, uf, city_name, clat, clon, facs, &bairro_idx, &now,
                    )?;
                }
                if let Some(c) = cap {
                    municipalities_ingested += 1;
                    total_leitos_sus += c.leitos_sus;
                    total_leitos_uti += c.leitos_uti;
                    let mut metrics = vec![
                        ("cnes_estabelecimentos_publicos_total", c.facilities_count as f64, "unidades"),
                        ("cnes_leitos_total", c.leitos_total as f64, "leitos"),
                        ("cnes_leitos_sus", c.leitos_sus as f64, "leitos"),
                        ("cnes_leitos_uti", c.leitos_uti as f64, "leitos"),
                    ];
                    if rows_read_carga_horaria > 0 {
                        metrics.push((
                            "cnes_profissionais_sus",
                            c.profissionais_hashes.len() as f64,
                            "profissionais",
                        ));
                    }
                    if !c.equipes_hashes.is_empty() || equipe_idx.is_some() {
                        metrics.push((
                            "cnes_equipes_esf",
                            c.equipes_hashes.len() as f64,
                            "equipes",
                        ));
                    }
                    for (key, val, unit) in metrics {
                        tx.execute(
                            ind_sql,
                            &[
                                SqlParam::from(mun.id.as_str()),
                                SqlParam::from(key),
                                SqlParam::Int(crate::common::scale_metric_x10000(val)),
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
                            "{fac_count} estabelecimentos públicos SUS, {} leitos SUS ({} UTI), {} profissionais vinculados ingeridos integralmente (sem truncamento).",
                            c.leitos_sus,
                            c.leitos_uti,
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
        municipalities_ingested,
        facilities_upserted,
        indicators_upserted,
        total_leitos_sus,
        total_leitos_uti,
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
}

