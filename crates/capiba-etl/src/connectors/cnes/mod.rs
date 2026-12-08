//! Official CNES / DataSUS connector (Axis B — SUS Public Health Network:
//! UBS, CAPS, UPAs, and Hospitals via `cnes.datasus.gov.br/services/estabelecimentos`,
//! `apidadosabertos.saude.gov.br` fallback, and national bulk ZIP archives).

mod bulk_parse;
mod bulk_sync;
mod online;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{SqlExec, SqlParam};
use serde_json::{Value, json};

use crate::common::neighborhood_match::{
    BairroIndex, find_managing_authority_for_domain_db, slugify, title_case_pt,
};

pub use bulk_sync::{CnesBulkReport, sync_cnes_bulk_db};
#[allow(unused_imports)]
pub(crate) use online::{
    CnesOnlineFetchResult, fetch_cnes_public_facilities_with_meta, parse_cnes_responses,
    parse_cnes_services_payload_with_meta,
};
#[cfg(all(test, feature = "sqlite"))]
pub(crate) use online::parse_cnes_services_payload;
pub use online::{CnesBatchReport, fetch_cnes_public_facilities, sync_cnes_batch_db};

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

/// Maps CNES unit type codes and facility names/descriptions into normalized facility categories.
pub(super) fn classify_cnes_unit_type(
    unit_code: i64,
    ds_tipo: Option<&str>,
    name: &str,
) -> Option<&'static str> {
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

/// Formats a normalized facility address from street, number, neighborhood, and fallback text.
pub(super) fn format_cnes_address(
    street: &str,
    num: &str,
    bairro: Option<&str>,
    fallback: &str,
) -> String {
    match (street.is_empty(), bairro) {
        (false, Some(b)) if !num.is_empty() => format!("{}, {} — {}", title_case_pt(street), num, b),
        (false, Some(b)) => format!("{} — {}", title_case_pt(street), b),
        (false, None) => title_case_pt(street),
        (true, Some(b)) => b.to_owned(),
        (true, None) => fallback.to_owned(),
    }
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
pub(super) fn persist_cnes_facilities_with_extra_db(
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
