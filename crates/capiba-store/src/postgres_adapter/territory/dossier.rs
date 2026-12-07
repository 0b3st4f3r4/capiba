//! PostgreSQL territorial dossier, active municipalities, entity reputation profile, and official channel registration.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::reputation::DEFAULT_MIN_QUORUM;
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::Row;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::ports::{
    OutboxSignerContext, RegisterOfficialChannelInput, RegisterOfficialChannelOut,
    ResolvedMunicipalityOut,
};
use crate::reputation_repo::{
    MetricTimeWindow,
    ReputationProfileOut,
    compute_hhi_10000_i64,
};
use crate::territory_repo::{
    AuthorityUnitOut, CommunityOrgOut, MunicipalitySummaryOut, PublicFacilityOut,
    TerritoryDossierOut, TerritoryIndicatorOut, TerritoryOut,
};

use super::super::capital::pg_list_contracts_with_audit;
use super::super::ledger::pg_append_ledger_event;
use super::super::signals::pg_list_signals_page_filtered;
use super::super::vault_notif_fed::pg_emit_outbox_event;
use super::super::{PostgresCivicStore, parse_json_obj, pg_err};


use super::comparison::pg_compute_subunit_dispersion;
use super::{
    PG_TERRITORY_ANCESTRY_SQL, PG_TERRITORY_SUBTREE_SQL,
    pg_compute_metrics_for_signals_windowed, pg_evaluate_official_outcome_index,
    pg_evaluate_structural_load,
    pg_resolve_mandate_signals_and_attribution, pg_signal_ids_for_entity, pg_upsert_data_provenance,
    row_to_pg_authority, row_to_pg_facility, row_to_pg_org, row_to_pg_territory,
};


pub(super) async fn pg_resolve_municipality_info_port(store: &PostgresCivicStore, territory_id: &str,) -> StoreResult<Option<ResolvedMunicipalityOut>> {
    let tid = territory_id.trim();
    if tid.is_empty() {
        return Ok(None);
    }
    let client = store.client().await?;
    struct RowData {
        id: String,
        parent_id: Option<String>,
        level: String,
        name: String,
        ibge_code: Option<String>,
        centroid_lat: Option<f64>,
        centroid_lon: Option<f64>,
        metadata_json: String,
    }
    let map_row = |r: Row| RowData {
        id: r.get(0),
        parent_id: r.get(1),
        level: r.get(2),
        name: r.get(3),
        ibge_code: r.get(4),
        centroid_lat: r.get(5),
        centroid_lon: r.get(6),
        metadata_json: r.get(7),
    };

    let direct = client
        .query_opt(
            "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
             FROM territories WHERE id = $1",
            &[&tid],
        )
        .await
        .map_err(|e| pg_err("resolve_mun_direct", e))?
        .map(map_row);

    let found_row = match direct {
        Some(row) => Some(row),
        None if tid.len() == 7 && tid.chars().all(|c| c.is_ascii_digit()) => client
            .query_opt(
                "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                 FROM territories WHERE ibge_code = $1 AND level = 'municipality' LIMIT 1",
                &[&tid],
            )
            .await
            .map_err(|e| pg_err("resolve_mun_ibge", e))?
            .map(map_row),
        None => None,
    };

    if let Some(mut cur) = found_row {
        let sub_lat = cur.centroid_lat;
        let sub_lon = cur.centroid_lon;
        for _ in 0..4 {
            if cur.level == "municipality" || cur.level == "state" || cur.level == "country" {
                break;
            }
            let Some(parent) = cur.parent_id.as_deref() else {
                break;
            };
            if let Some(pr) = client
                .query_opt(
                    "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                     FROM territories WHERE id = $1",
                    &[&parent],
                )
                .await
                .map_err(|e| pg_err("resolve_mun_parent", e))?
            {
                cur = map_row(pr);
            } else {
                break;
            }
        }

        let meta_val = serde_json::from_str::<Value>(&cur.metadata_json).ok();
        let mut uf = meta_val
            .as_ref()
            .and_then(|v| v.get("uf").and_then(Value::as_str))
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| s.len() == 2)
            .or_else(|| {
                cur.parent_id
                    .as_deref()
                    .and_then(|p| p.strip_prefix("br-"))
                    .filter(|s| s.len() == 2)
                    .map(str::to_ascii_uppercase)
            });
        if uf.is_none() && cur.level == "state" {
            uf = cur
                .id
                .strip_prefix("br-")
                .filter(|s| s.len() == 2)
                .map(str::to_ascii_uppercase);
        }

        let mut state_name: Option<String> = None;
        let mut region: Option<String> = None;
        let mut lat = cur.centroid_lat.or(sub_lat);
        let mut lon = cur.centroid_lon.or(sub_lon);

        if let Some(ref ibge) = cur.ibge_code
            && let Ok(Some(cr)) = client
                .query_opt(
                    "SELECT uf, state_name, region_name, centroid_lat, centroid_lon
                     FROM municipalities_catalog WHERE ibge_code = $1",
                    &[&ibge],
                )
                .await
        {
            uf = Some(cr.get(0));
            state_name = Some(cr.get(1));
            region = Some(cr.get(2));
            if lat.is_none() {
                lat = cr.get(3);
            }
            if lon.is_none() {
                lon = cr.get(4);
            }
        }

        return Ok(Some(ResolvedMunicipalityOut {
            requested_territory_id: tid.to_owned(),
            municipality_id: cur.id,
            city_name: cur.name,
            uf,
            state_name,
            region,
            ibge_code: cur.ibge_code,
            lat,
            lon,
        }));
    }

    if tid.len() == 7
        && tid.chars().all(|c| c.is_ascii_digit())
        && let Ok(Some(cr)) = client
            .query_opt(
                "SELECT name, uf, state_name, region_name, centroid_lat, centroid_lon
                 FROM municipalities_catalog WHERE ibge_code = $1",
                &[&tid],
            )
            .await
    {
        let name: String = cr.get(0);
        let uf: String = cr.get(1);
        let state_name: String = cr.get(2);
        let region: String = cr.get(3);
        let c_lat: Option<f64> = cr.get(4);
        let c_lon: Option<f64> = cr.get(5);
        let mun_id = format!("br-{}-{tid}", uf.to_ascii_lowercase());
        return Ok(Some(ResolvedMunicipalityOut {
            requested_territory_id: tid.to_owned(),
            municipality_id: mun_id,
            city_name: name,
            uf: Some(uf),
            state_name: Some(state_name),
            region: Some(region),
            ibge_code: Some(tid.to_owned()),
            lat: c_lat,
            lon: c_lon,
        }));
    }

    Ok(None)
}

pub(super) async fn pg_list_active_municipalities_port(store: &PostgresCivicStore) -> StoreResult<Vec<MunicipalitySummaryOut>> {
    let client = store.client().await?;
    let base_rows = client
        .query(
            "SELECT DISTINCT m.id, m.parent_id, m.name, m.ibge_code, m.centroid_lat, m.centroid_lon, m.metadata_json
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality'
             ORDER BY m.name ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_base", e))?;
    if base_rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    let mut sub_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_rpa", e))?
    {
        let id: String = r.get(0);
        let pid: String = r.get(1);
        *sub_cnt_by_mun.entry(pid.clone()).or_insert(0) += 1;
        sub_to_mun.insert(id, pid);
    }

    let mut nb_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT parent_id, COUNT(*)::BIGINT FROM territories WHERE level = 'neighborhood' AND parent_id IS NOT NULL GROUP BY parent_id",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_nb", e))?
    {
        let pid: String = r.get(0);
        let cnt: i64 = r.get(1);
        let mun = sub_to_mun.get(&pid).cloned().unwrap_or(pid);
        *nb_cnt_by_mun.entry(mun).or_insert(0) += cnt;
    }

    let mut fac_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
             FROM public_facilities f
             JOIN territories t ON t.id = f.territory_id
             WHERE (f.facility_type NOT IN ('school', 'daycare')
                    OR COALESCE(CASE WHEN f.metadata_json LIKE '{%' THEN (f.metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))
             GROUP BY t.id, t.level, t.parent_id",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_fac", e))?
    {
        let tid: String = r.get(0);
        let lvl: String = r.get(1);
        let pid: Option<String> = r.get(2);
        let cnt: i64 = r.get(3);
        let mun = if lvl == "municipality" {
            tid
        } else if let Some(p) = pid {
            sub_to_mun.get(&p).cloned().unwrap_or(p)
        } else {
            tid
        };
        *fac_cnt_by_mun.entry(mun).or_insert(0) += cnt;
    }

    let mut sig_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
             FROM algedonic_signals s
             JOIN territories t ON t.id = s.territory_id
             GROUP BY t.id, t.level, t.parent_id",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_sig", e))?
    {
        let tid: String = r.get(0);
        let lvl: String = r.get(1);
        let pid: Option<String> = r.get(2);
        let cnt: i64 = r.get(3);
        let mun = if lvl == "municipality" {
            tid
        } else if let Some(p) = pid {
            sub_to_mun.get(&p).cloned().unwrap_or(p)
        } else {
            tid
        };
        *sig_cnt_by_mun.entry(mun).or_insert(0) += cnt;
    }

    let mut pop_by_mun: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT ti.territory_id, (ti.metric_value_x10000 + 5000) / 10000
             FROM territory_indicators ti
             JOIN territories t ON t.id = ti.territory_id
             WHERE t.level = 'municipality' AND ti.metric_key = 'populacao_total'
             ORDER BY ti.reference_year ASC, ti.updated_at ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("list_active_muns_pop", e))?
    {
        pop_by_mun.insert(r.get(0), r.get(1));
    }

    let mut out = Vec::with_capacity(base_rows.len());
    for r in base_rows {
        let id: String = r.get(0);
        let parent_id: Option<String> = r.get(1);
        let name: String = r.get(2);
        let ibge_code: Option<String> = r.get(3);
        let clat: Option<f64> = r.get(4);
        let clon: Option<f64> = r.get(5);
        let meta_raw: Option<String> = r.get(6);
        let meta = parse_json_obj(meta_raw);
        let uf = meta
            .get("uf")
            .and_then(Value::as_str)
            .map(str::to_uppercase)
            .or_else(|| {
                parent_id
                    .as_deref()
                    .and_then(|p| p.strip_prefix("br-"))
                    .map(str::to_uppercase)
            })
            .unwrap_or_else(|| String::from("BR"));

        let subregions_count = sub_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let neighborhoods_count = nb_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let facilities_count = fac_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let signals_count = sig_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let population = pop_by_mun.get(&id).copied();

        out.push(MunicipalitySummaryOut {
            id,
            parent_id,
            name,
            uf,
            ibge_code,
            centroid_lat: clat,
            centroid_lon: clon,
            population,
            subregions_count,
            neighborhoods_count,
            facilities_count,
            signals_count,
            metadata: meta,
        });
    }
    out.sort_by(|a, b| {
        b.population
            .cmp(&a.population)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

pub(super) async fn pg_get_reputation_profile_port(store: &PostgresCivicStore, entity_type: &str,
        entity_id: &str,
        min_quorum: Option<i64>,) -> StoreResult<ReputationProfileOut> {
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }
    let client = store.client().await?;
    let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
    let now_str = utc_now_iso();

    let (name, subtitle, territory_id, mut related): (String, String, Option<String>, Value) =
        match entity_type {
            "facility" => {
                let row = client
                    .query_opt(
                        "SELECT f.name, f.facility_type, f.managing_sphere, f.territory_id,
                                t.name, f.managing_authority_id, au.name, f.address, f.source_name
                         FROM public_facilities f
                         LEFT JOIN territories t ON t.id = f.territory_id
                         LEFT JOIN authority_units au ON au.id = f.managing_authority_id
                         WHERE f.id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_facility", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Equipamento inexistente: {entity_id}"
                    )));
                };
                let fname: String = r.get(0);
                let ftype: String = r.get(1);
                let sphere: String = r.get(2);
                let tid: String = r.get(3);
                let tname: Option<String> = r.get(4);
                let maid: Option<String> = r.get(5);
                let maname: Option<String> = r.get(6);
                let addr: Option<String> = r.get(7);
                let src: String = r.get(8);
                let loc = tname.clone().unwrap_or_else(|| tid.clone());
                let rel = json!({
                    "territory": { "id": tid, "name": tname },
                    "managing_authority": maid.map(|id| json!({ "id": id, "name": maname })),
                    "address": addr,
                    "source_name": src,
                });
                (fname, format!("{ftype} ({sphere}) · {loc}"), Some(tid), rel)
            }
            "authority" => {
                let row = client
                    .query_opt(
                        "SELECT name, branch, unit_kind, scope_level, sla_days::BIGINT,
                                can_receive_direct_dispatch::BIGINT
                         FROM authority_units WHERE id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_auth", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Autoridade inexistente: {entity_id}"
                    )));
                };
                let aname: String = r.get(0);
                let branch: String = r.get(1);
                let kind: String = r.get(2);
                let scope: String = r.get(3);
                let sla_days: i64 = r.get(4);
                let can_disp: i64 = r.get(5);

                let terrs: Vec<Value> = client
                    .query(
                        "SELECT t.id, t.name, t.level
                         FROM authority_territories at
                         JOIN territories t ON t.id = at.territory_id
                         WHERE at.authority_unit_id = $1
                         ORDER BY CASE t.level
                             WHEN 'municipality' THEN 0
                             WHEN 'rpa_or_district' THEN 1
                             WHEN 'neighborhood' THEN 2
                             WHEN 'state' THEN 3
                             ELSE 4
                         END",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_auth_terrs", e))?
                    .into_iter()
                    .map(|tr| {
                        json!({
                            "id": tr.get::<_, String>(0),
                            "name": tr.get::<_, String>(1),
                            "level": tr.get::<_, String>(2),
                        })
                    })
                    .collect();
                let tid = terrs
                    .first()
                    .and_then(|v| v.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from);
                let facs: Vec<Value> = client
                    .query(
                        "SELECT id, name, facility_type FROM public_facilities
                         WHERE managing_authority_id = $1 LIMIT 15",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_auth_facs", e))?
                    .into_iter()
                    .map(|fr| {
                        json!({
                            "id": fr.get::<_, String>(0),
                            "name": fr.get::<_, String>(1),
                            "facility_type": fr.get::<_, String>(2),
                        })
                    })
                    .collect();
                let rel = json!({
                    "territories": terrs,
                    "managed_facilities": facs,
                    "sla_days": sla_days,
                    "can_receive_direct_dispatch": can_disp != 0,
                });
                (aname, format!("{branch} · {kind} · {scope}"), tid, rel)
            }
            "territory" => {
                let row = client
                    .query_opt(
                        "SELECT name, level, ibge_code FROM territories WHERE id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_terr", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Território inexistente: {entity_id}"
                    )));
                };
                let tname: String = r.get(0);
                let level: String = r.get(1);
                let ibge: Option<String> = r.get(2);
                let votes: Vec<Value> = client
                    .query(
                        "SELECT m.id, m.holder_name, m.role_title, m.party_acronym,
                                v.nominal_votes, v.vote_share_ppm, v.election_year::BIGINT
                         FROM mandate_territory_votes v
                         JOIN mandates m ON m.id = v.mandate_id
                         WHERE v.territory_id = $1 AND m.status = 'active'
                         ORDER BY v.election_year DESC, v.nominal_votes DESC
                         LIMIT 5",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_terr_votes", e))?
                    .into_iter()
                    .map(|vr| {
                        let share_ppm: i64 = vr.get(5);
                        json!({
                            "mandate_id": vr.get::<_, String>(0),
                            "holder_name": vr.get::<_, String>(1),
                            "role_title": vr.get::<_, String>(2),
                            "party_acronym": vr.get::<_, Option<String>>(3),
                            "nominal_votes": vr.get::<_, i64>(4),
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                            "election_year": vr.get::<_, i64>(6),
                        })
                    })
                    .collect();
                let rel = json!({
                    "ibge_code": ibge,
                    "top_tse_mandates": votes,
                });
                (tname, level, Some(String::from(entity_id)), rel)
            }
            "mandate" => {
                let row = client
                    .query_opt(
                        "SELECT m.holder_name, m.role_title, m.party_acronym,
                                m.authority_unit_id, u.name, m.election_year::BIGINT
                         FROM mandates m
                         JOIN authority_units u ON u.id = m.authority_unit_id
                         WHERE m.id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_mandate", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Mandato inexistente: {entity_id}"
                    )));
                };
                let holder: String = r.get(0);
                let role: String = r.get(1);
                let party: Option<String> = r.get(2);
                let auid: String = r.get(3);
                let office: String = r.get(4);
                let mandate_election_year: Option<i64> = r.get(5);
                let holder_name_match = holder.clone();
                let display = match party {
                    Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                    _ => holder,
                };
                let votes: Vec<Value> = client
                    .query(
                        "SELECT v.territory_id, t.name, v.election_year::BIGINT, v.nominal_votes, v.vote_share_ppm
                         FROM mandate_territory_votes v
                         JOIN territories t ON t.id = v.territory_id
                         WHERE v.mandate_id = $1
                         ORDER BY v.nominal_votes DESC
                         LIMIT 6",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_mandate_votes", e))?
                    .into_iter()
                    .map(|vr| {
                        let share_ppm: i64 = vr.get(4);
                        json!({
                            "territory_id": vr.get::<_, String>(0),
                            "territory_name": vr.get::<_, String>(1),
                            "election_year": vr.get::<_, i64>(2),
                            "nominal_votes": vr.get::<_, i64>(3),
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                        })
                    })
                    .collect();
                let vote_counts: Vec<i64> = votes
                    .iter()
                    .filter_map(|v| v.get("nominal_votes").and_then(Value::as_i64))
                    .collect();
                let votes_concentration_hhi = compute_hhi_10000_i64(&vote_counts);
                let mut paired_geo = Vec::with_capacity(votes.len());
                for v in &votes {
                    let v_tid = v.get("territory_id").and_then(Value::as_str).unwrap_or("");
                    let v_tname = v.get("territory_name").and_then(Value::as_str).unwrap_or("");
                    let v_yr = v.get("election_year").and_then(Value::as_i64).unwrap_or(0);
                    let v_votes = v.get("nominal_votes").and_then(Value::as_i64).unwrap_or(0);
                    let v_share_ppm = v.get("vote_share_ppm").and_then(Value::as_i64).unwrap_or(0);
                    let am_row = client
                        .query_one(
                            "SELECT COUNT(*)::BIGINT, COALESCE(SUM(pa.allocated_cents), 0)::BIGINT, COALESCE(SUM(pa.paid_cents), 0)::BIGINT
                             FROM parliamentary_amendments pa
                             JOIN mandates m2 ON m2.id = pa.mandate_id
                             WHERE pa.territory_id = $1
                               AND (pa.mandate_id = $2 OR LOWER(TRIM(m2.holder_name)) = LOWER(TRIM($3)))",
                            &[&v_tid, &entity_id, &holder_name_match],
                        )
                        .await
                        .ok();
                    let (am_cnt, am_alloc_c, am_paid_c): (i64, i64, i64) = am_row
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .unwrap_or((0, 0, 0));
                    let idhm_x10000: Option<i64> = client
                        .query_opt(
                            "SELECT metric_value_x10000 FROM territory_indicators
                             WHERE territory_id = $1 AND metric_key = 'adh_idhm'
                             ORDER BY reference_year DESC, updated_at DESC, id DESC LIMIT 1",
                            &[&v_tid],
                        )
                        .await
                        .ok()
                        .flatten()
                        .map(|r| r.get(0));
                    let rcl_x10000: Option<i64> = client
                        .query_opt(
                            "SELECT metric_value_x10000 FROM territory_indicators
                             WHERE territory_id = $1 AND metric_key = 'capag_rcl_brl'
                             ORDER BY reference_year DESC, updated_at DESC, id DESC LIMIT 1",
                            &[&v_tid],
                        )
                        .await
                        .ok()
                        .flatten()
                        .map(|r| r.get(0));
                    paired_geo.push(json!({
                        "territory_id": v_tid,
                        "territory_name": v_tname,
                        "election_year": v_yr,
                        "nominal_votes": v_votes,
                        "vote_share_ppm": v_share_ppm,
                        "amendments_count": am_cnt,
                        "amendments_allocated_brl": ((am_alloc_c as f64) / 100.0 * 100.0).round() / 100.0,
                        "amendments_paid_brl": ((am_paid_c as f64) / 100.0 * 100.0).round() / 100.0,
                        "adh_idhm": idhm_x10000.map(|x| ((x as f64) / 10_000.0 * 1000.0).round() / 1000.0),
                        "rcl_brl": rcl_x10000.map(|x| ((x as f64) / 10_000.0 * 100.0).round() / 100.0),
                    }));
                }
                let tid = votes
                    .first()
                    .and_then(|v| v.get("territory_id"))
                    .and_then(Value::as_str)
                    .map(String::from);
                let attr = pg_resolve_mandate_signals_and_attribution(
                    &client, entity_id, &now_str,
                )
                .await?;
                let eff_election_year = mandate_election_year.or_else(|| {
                    votes
                        .first()
                        .and_then(|v| v.get("election_year"))
                        .and_then(Value::as_i64)
                });
                let pre_election_window_90d = attr.as_ref().and_then(|a| {
                    crate::reputation_repo::evaluate_pre_election_window_90d(
                        eff_election_year,
                        &a.all_signal_created_at,
                    )
                });
                let rel = json!({
                    "authority_unit_id": auid,
                    "office_name": office,
                    "tse_votes_by_territory": votes,
                    "votes_concentration_hhi": votes_concentration_hhi,
                    "electoral_amendments_geography": paired_geo,
                    "mandate_status": attr.as_ref().map(|a| a.status.clone()),
                    "term_start": attr.as_ref().map(|a| a.term_start.clone()),
                    "term_end": attr.as_ref().and_then(|a| a.term_end.clone()),
                    "responsibility_window": attr.as_ref().map(|a| json!({
                        "start": a.term_start,
                        "end": a.effective_window_end,
                    })),
                    "pre_election_window_90d": pre_election_window_90d,
                    "attribution_breakdown": attr.as_ref().map(|a| json!({
                        "in_term_signals": a.in_term_signals,
                        "pre_term_inherited_signals": a.pre_term_inherited_signals,
                        "excluded_pre_term_closed_signals": a.excluded_pre_term_closed_signals,
                        "excluded_post_term_signals": a.excluded_post_term_signals,
                        "excluded_unparseable_signals": a.excluded_unparseable_signals,
                    })),
                });
                (display, format!("{role} · {office}"), tid, rel)
            }
            "contractor" => {
                let row = client
                    .query_opt(
                        "SELECT cnpj, legal_name, trade_name, entity_kind, source_name
                         FROM contractors WHERE id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_contractor", e))?;
                let Some(r) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Contratada inexistente: {entity_id}"
                    )));
                };
                let cnpj: String = r.get(0);
                let legal: String = r.get(1);
                let trade: Option<String> = r.get(2);
                let kind: String = r.get(3);
                let src: String = r.get(4);
                let contracts = pg_list_contracts_with_audit(
                    &client,
                    Some(entity_id),
                    None,
                    None,
                    false,
                )
                .await?;
                let partners: Vec<Value> = client
                    .query(
                        "SELECT partner_name, role_description, reference_year::BIGINT, source_name
                         FROM contractor_partners_qsa WHERE contractor_id = $1",
                        &[&entity_id],
                    )
                    .await
                    .map_err(|e| pg_err("rep_profile_contractor_qsa", e))?
                    .into_iter()
                    .map(|pr| {
                        json!({
                            "partner_name": pr.get::<_, String>(0),
                            "role_description": pr.get::<_, Option<String>>(1),
                            "reference_year": pr.get::<_, Option<i64>>(2),
                            "source_name": pr.get::<_, String>(3),
                        })
                    })
                    .collect();
                let tid = contracts.first().map(|c| c.territory_id.clone());
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let rel = json!({
                    "cnpj": cnpj,
                    "legal_name": legal,
                    "entity_kind": kind,
                    "contracts": contracts,
                    "capital_divergence_alert": has_div,
                    "qsa_partners": partners,
                    "source_name": src,
                });
                let sub = format!("CNPJ {cnpj} · {kind} · {legal}");
                (trade.unwrap_or(legal), sub, tid, rel)
            }
            _ => unreachable!(),
        };

    let mandate_attr = if entity_type == "mandate" {
        pg_resolve_mandate_signals_and_attribution(&client, entity_id, &now_str).await?
    } else {
        None
    };
    let sids = if let Some(ref attr) = mandate_attr {
        attr.signal_ids.clone()
    } else {
        pg_signal_ids_for_entity(&client, entity_type, entity_id).await?
    };
    let auth_filter = match entity_type {
        "authority" => Some(entity_id),
        "mandate" => mandate_attr.as_ref().map(|a| a.authority_unit_id.as_str()),
        _ => None,
    };
    let mandate_win = mandate_attr.as_ref().map(|a| MetricTimeWindow {
        start_iso: &a.term_start,
        end_iso: &a.effective_window_end,
    });
    let metrics = pg_compute_metrics_for_signals_windowed(
        &client,
        &sids,
        &now_str,
        mq,
        true,
        auth_filter,
        mandate_win,
    )
    .await?;
    let load = pg_evaluate_structural_load(&client, territory_id.as_deref()).await?;
    let official_outcome_index = if matches!(entity_type, "territory" | "authority") {
        pg_evaluate_official_outcome_index(&client, territory_id.as_deref()).await?
    } else {
        None
    };

    if let Some(disp) =
        pg_compute_subunit_dispersion(&client, entity_type, entity_id, &now_str).await?
        && let Some(obj) = related.as_object_mut()
    {
        obj.insert(String::from("subunit_dispersion"), disp);
    }

    let mut recent_signals = Vec::new();
    if !sids.is_empty() {
        let srows = client
            .query(
                "SELECT s.id, s.protocol_code, s.summary, s.trust_tier, s.severity::BIGINT,
                        s.algedonic_score_x100, s.current_escalation_stage::BIGINT, s.created_at,
                        s.external_protocol_channel, s.external_protocol_code,
                        t.name AS territory_name,
                        COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc WHERE sc.signal_id = s.id), 0)::BIGINT AS adherents
                 FROM algedonic_signals s
                 LEFT JOIN territories t ON t.id = s.territory_id
                 WHERE s.id = ANY($1)
                 ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
                 LIMIT 20",
                &[&sids],
            )
            .await
            .map_err(|e| pg_err("rep_profile_recent_signals", e))?;
        recent_signals = srows
            .into_iter()
            .map(|r| {
                let score_x100: i64 = r.get(5);
                json!({
                    "id": r.get::<_, String>(0),
                    "protocol_code": r.get::<_, String>(1),
                    "summary": r.get::<_, String>(2),
                    "trust_tier": r.get::<_, String>(3),
                    "severity": r.get::<_, i64>(4),
                    "algedonic_score": (score_x100 as f64) / 100.0,
                    "algedonic_score_x100": score_x100,
                    "current_escalation_stage": r.get::<_, i64>(6),
                    "created_at": r.get::<_, String>(7),
                    "external_protocol_channel": r.get::<_, Option<String>>(8),
                    "external_protocol_code": r.get::<_, Option<String>>(9),
                    "territory_name": r.get::<_, Option<String>>(10),
                    "adherents": r.get::<_, i64>(11),
                })
            })
            .collect();
    }

    Ok(ReputationProfileOut {
        entity_type: String::from(entity_type),
        entity_id: String::from(entity_id),
        name,
        subtitle,
        territory_id,
        reputation: metrics.into(),
        structural_load: load,
        official_outcome_index,
        related,
        recent_signals,
    })
}

pub(super) async fn pg_register_official_channel_port(store: &PostgresCivicStore, input: &RegisterOfficialChannelInput,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<RegisterOfficialChannelOut> {
    store.ensure_writable()?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("register_official_channel_tx", e))?;

    let org_status: Option<String> = tx
        .query_opt(
            "SELECT verification_status FROM community_orgs WHERE id = $1",
            &[&input.community_org_id],
        )
        .await
        .map_err(|e| pg_err("reg_channel_org", e))?
        .map(|r| r.get(0));
    if org_status.as_deref() != Some("verified") {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(
                "Apenas organizações comunitárias verificadas podem registrar canais oficiais.",
            ),
        });
    }

    let current_raw: String = tx
        .query_opt(
            "SELECT official_channels_json FROM authority_units WHERE id = $1",
            &[&input.authority_id],
        )
        .await
        .map_err(|e| pg_err("reg_channel_auth", e))?
        .map(|r| r.get(0))
        .ok_or_else(|| {
            StoreError::NotFound(format!("Autoridade inexistente: {}", input.authority_id))
        })?;

    let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&current_raw)
        .unwrap_or_default();
    let now = utc_now_iso();
    map.insert(
        input.channel_type.clone(),
        Value::String(input.channel_value.clone()),
    );
    map.insert(String::from("dominio_validado"), Value::Bool(true));
    map.insert(
        String::from("verified_by_org"),
        Value::String(input.community_org_id.clone()),
    );
    map.insert(String::from("verified_at"), Value::String(now.clone()));
    let official_channels = Value::Object(map);
    let new_json = official_channels.to_string();

    tx.execute(
        "UPDATE authority_units SET official_channels_json = $1 WHERE id = $2",
        &[&new_json, &input.authority_id],
    )
    .await
    .map_err(|e| pg_err("reg_channel_update", e))?;

    let primary_terr: Option<String> = tx
        .query_opt(
            "SELECT territory_id FROM authority_territories WHERE authority_unit_id = $1 LIMIT 1",
            &[&input.authority_id],
        )
        .await
        .map_err(|e| pg_err("reg_channel_terr", e))?
        .map(|r| r.get(0));

    if let Some(ref tid) = primary_terr {
        pg_upsert_data_provenance(
            &tx,
            tid,
            "F",
            "canais_institucionais_verificados",
            "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
            "ingested",
            Some(2026),
            1,
            Some(&input.channel_value),
            None,
            &format!(
                "Canal '{}' validado para {} por {}.",
                input.channel_type, input.authority_id, input.community_org_id
            ),
            &now,
        )
        .await?;
    }

    let entry = pg_append_ledger_event(
        &tx,
        "official_channel_verified",
        &input.authority_id,
        &json!({
            "authority_unit_id": input.authority_id,
            "channel_type": input.channel_type,
            "channel_value": input.channel_value,
            "verified_by_org": input.community_org_id,
            "justification": input.justification,
        }),
        Some(&now),
    )
    .await?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_outbox_event(
            &tx,
            ctx,
            "authority_official_channel_registered",
            &input.authority_id,
            &format!("{}:{}", input.authority_id, input.channel_type),
            &json!({
                "authority_unit_id": input.authority_id,
                "channel_type": input.channel_type,
                "channel_value": input.channel_value,
                "community_org_id": input.community_org_id,
                "verified_at": now,
            }),
            false,
        )
        .await;
    }

    tx.commit()
        .await
        .map_err(|e| pg_err("reg_channel_commit", e))?;

    Ok(RegisterOfficialChannelOut {
        authority_unit_id: input.authority_id.clone(),
        official_channels,
        ledger_seq: entry.seq,
        entry_hash: entry.entry_hash,
    })
}

pub(crate) async fn pg_get_territory_dossier_with_anomalies<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    include_anomalies: bool,
) -> StoreResult<TerritoryDossierOut> {
    let trow = client
        .query_opt(
            "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json
             FROM territories WHERE id = $1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("dossier_terr", e))?;
    let Some(tr) = trow else {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    };
    let territory = row_to_pg_territory(&tr)?;

    let child_rows = client
        .query(
            "SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json
             FROM territories
             WHERE parent_id = $1
             ORDER BY CASE level
                 WHEN 'rpa_or_district' THEN 1
                 WHEN 'neighborhood' THEN 2
                 WHEN 'census_tract' THEN 3
                 WHEN 'custom_zone' THEN 4
                 ELSE 5
             END, name ASC",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("dossier_children", e))?;
    let children: Vec<TerritoryOut> = child_rows
        .iter()
        .map(row_to_pg_territory)
        .collect::<StoreResult<Vec<_>>>()?;

    let ind_rows = client
        .query(
            "SELECT metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url,
                    COALESCE(is_provisional, 0)::BIGINT, reference_period
             FROM territory_indicators
             WHERE territory_id = $1
             ORDER BY metric_key ASC, reference_year DESC",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("dossier_indicators", e))?;
    let mut indicators: Vec<TerritoryIndicatorOut> = ind_rows
        .into_iter()
        .map(|r| {
            let val_x10000: i64 = r.get(1);
            TerritoryIndicatorOut {
                metric_key: r.get(0),
                metric_value: (val_x10000 as f64) / 10_000.0,
                metric_value_x10000: val_x10000,
                unit: r.get(2),
                reference_year: r.get(3),
                source_name: r.get(4),
                source_url: r.get(5),
                is_provisional: r.get::<_, i64>(6) != 0,
                reference_period: r.get(7),
                aggregated_subdivisions_covered: None,
                aggregated_subdivisions_total: None,
                coverage_ratio_ppm: None,
                municipal_fallback: false,
                ecological_scale: None,
            }
        })
        .collect();

    let direct_indicators_empty = indicators.is_empty();

    // Aggregate summable descendant indicators via maximal antichain at single target_year (`DEC-111`)
    let direct_keys: HashSet<String> = indicators.iter().map(|i| i.metric_key.clone()).collect();
    let edge_sql = format!(
        "SELECT id, parent_id FROM territories
         WHERE id IN ({PG_TERRITORY_SUBTREE_SQL}) AND id != $1"
    );
    let descendant_edges: Vec<(String, Option<String>)> = client
        .query(&edge_sql, &[&territory_id])
        .await
        .map_err(|e| pg_err("dossier_desc_edges", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let desc_sql = format!(
        "SELECT territory_id, metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url,
                COALESCE(is_provisional, 0)::BIGINT
         FROM territory_indicators
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
           AND territory_id != $1
         ORDER BY territory_id ASC, metric_key ASC, reference_year DESC"
    );
    type PgDescendantIndicatorRow = (String, String, i64, String, i64, String, Option<String>, bool);
    let raw_desc_rows: Vec<PgDescendantIndicatorRow> =
        client
            .query(&desc_sql, &[&territory_id])
            .await
            .map_err(|e| pg_err("dossier_desc_indicators", e))?
            .into_iter()
            .map(|r| {
                (
                    r.get(0),
                    r.get(1),
                    r.get(2),
                    r.get(3),
                    r.get(4),
                    r.get(5),
                    r.get(6),
                    r.get::<_, i64>(7) != 0,
                )
            })
            .collect();
    crate::territory_repo::compute_antichain_aggregated_indicators(
        territory_id,
        &direct_keys,
        &descendant_edges,
        &raw_desc_rows,
        &mut indicators,
    );

    let fac_sql = format!(
        "SELECT id, territory_id, facility_type, managing_sphere, policy_domain_code,
                managing_authority_id, name, address, lat, lon, source_name, metadata_json
         FROM public_facilities
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
         ORDER BY facility_type ASC, name ASC"
    );
    let fac_rows = client
        .query(&fac_sql, &[&territory_id])
        .await
        .map_err(|e| pg_err("dossier_facilities", e))?;
    let facilities: Vec<PublicFacilityOut> = fac_rows
        .iter()
        .map(row_to_pg_facility)
        .collect::<StoreResult<Vec<_>>>()?;

    let mut facilities_by_type = BTreeMap::new();
    for f in &facilities {
        *facilities_by_type.entry(f.facility_type.clone()).or_insert(0) += 1;
    }

    let auth_sql = format!(
        "SELECT u.id, u.parent_unit_id, u.name, u.branch, u.unit_kind,
                u.scope_level, u.can_receive_direct_dispatch, u.escalation_target_id,
                u.sla_days, u.official_channels_json, u.active
         FROM authority_units u
         WHERE u.active = 1
           AND EXISTS (
               SELECT 1
               FROM authority_territories at
               WHERE at.authority_unit_id = u.id
                 AND at.territory_id IN ({PG_TERRITORY_ANCESTRY_SQL})
           )
         ORDER BY CASE u.scope_level
             WHEN 'sub_municipal' THEN 1
             WHEN 'municipal' THEN 2
             WHEN 'state' THEN 3
             ELSE 4
         END, u.name ASC"
    );
    let auth_rows = client
        .query(&auth_sql, &[&territory_id])
        .await
        .map_err(|e| pg_err("dossier_authorities", e))?;
    let authorities: Vec<AuthorityUnitOut> = auth_rows
        .iter()
        .map(row_to_pg_authority)
        .collect::<StoreResult<Vec<_>>>()?;

    let org_sql = format!(
        "SELECT id, name, territory_id, org_type, verification_status, contact_public_json, created_at, public_key_pem
         FROM community_orgs
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
         ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC"
    );
    let org_rows = client
        .query(&org_sql, &[&territory_id])
        .await
        .map_err(|e| pg_err("dossier_orgs", e))?;
    let community_orgs: Vec<CommunityOrgOut> = org_rows
        .iter()
        .map(row_to_pg_org)
        .collect::<StoreResult<Vec<_>>>()?;

    let anomaly_sql = format!(
        "SELECT COUNT(*)::BIGINT FROM algedonic_signals
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
           AND trust_tier = 'flagged_anomaly'"
    );
    let flagged_anomaly_count: i64 = client
        .query_one(&anomaly_sql, &[&territory_id])
        .await
        .map_err(|e| pg_err("dossier_anomaly_cnt", e))?
        .get(0);

    let (signals, _) = pg_list_signals_page_filtered(
        client,
        Some(territory_id),
        None,
        None,
        None,
        !include_anomalies,
        50,
        0,
    )
    .await?;

    let is_sub_municipal = matches!(
        territory.level.as_str(),
        "rpa_or_district" | "neighborhood" | "census_tract" | "custom_zone"
    );
    let mut inherited_mun_indicators: Vec<TerritoryIndicatorOut> = Vec::new();
    if is_sub_municipal {
        let mun_sql = format!(
            "SELECT id FROM territories
             WHERE id IN ({PG_TERRITORY_ANCESTRY_SQL})
               AND level = 'municipality'
               AND id != $1
             LIMIT 1"
        );
        if let Some(mun_row) = client
            .query_opt(&mun_sql, &[&territory_id])
            .await
            .map_err(|e| pg_err("dossier_parent_mun", e))?
        {
            let mun_id: String = mun_row.get(0);
            let mun_ind_rows = client
                .query(
                    "SELECT metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name, source_url,
                            COALESCE(is_provisional, 0)::BIGINT, reference_period
                     FROM territory_indicators
                     WHERE territory_id = $1
                     ORDER BY metric_key ASC, reference_year DESC, updated_at DESC, id DESC",
                    &[&mun_id],
                )
                .await
                .map_err(|e| pg_err("dossier_parent_mun_indicators", e))?;
            inherited_mun_indicators = mun_ind_rows
                .into_iter()
                .map(|r| {
                    let val_x10000: i64 = r.get(1);
                    TerritoryIndicatorOut {
                        metric_key: r.get(0),
                        metric_value: (val_x10000 as f64) / 10_000.0,
                        metric_value_x10000: val_x10000,
                        unit: r.get(2),
                        reference_year: r.get(3),
                        source_name: r.get(4),
                        source_url: r.get(5),
                        is_provisional: r.get::<_, i64>(6) != 0,
                        reference_period: r.get(7),
                        aggregated_subdivisions_covered: None,
                        aggregated_subdivisions_total: None,
                        coverage_ratio_ppm: None,
                        municipal_fallback: true,
                        ecological_scale: Some(String::from("municipal")),
                    }
                })
                .collect();
        }
    }

    let data_resolution_note = crate::territory_repo::finalize_sub_municipal_dossier_indicators(
        &territory.level,
        direct_indicators_empty,
        facilities.is_empty(),
        &mut indicators,
        inherited_mun_indicators,
    );

    Ok(TerritoryDossierOut {
        territory,
        children,
        indicators,
        facilities_by_type,
        facilities,
        authorities,
        community_orgs,
        signals,
        flagged_anomaly_count,
        data_resolution_note,
    })
}
