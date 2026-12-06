#![forbid(unsafe_code)]

//! Conector Oficial Rede Mapas Culturais / MinC (Eixo B: Espaços Culturais & Esportivos).
//!
//! Consulta a API pública oficial (`https://mapa.cultura.gov.br/api/space/find`) em lote por UF
//! ou importa dumps JSON locais (`--import-mapas-culturais`), classifica deterministicamente em
//! `cultural_space` ou `sports_space`, resolve bairros/distritos via `BairroIndex` e registra
//! proveniência verificável com `payload_sha256` em `territory_data_provenance`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde_json::{Value, json};

use crate::common::bairro_match::{
    BairroIndex, TargetMunicipalities, TargetMunicipality, find_managing_authority_for_domain_db,
    resolve_target_municipalities_db,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, get_bytes_with_retry, percent_encode_query};
use crate::common::provenance::AxisBSyncReport;

pub const MAPAS_CULTURAIS_API_URL: &str = "https://mapa.cultura.gov.br/api/space/find";
const MAX_UF_PAGES: usize = 100;
const PAGE_SIZE: usize = 200;

#[derive(Debug, Clone)]
pub struct CulturalSpaceRecord {
    pub external_id: String,
    pub name: String,
    pub facility_type: &'static str, // "cultural_space" | "sports_space"
    pub managing_sphere: &'static str,
    pub uf: Option<String>,
    pub municipality: Option<String>,
    pub bairro_raw: Option<String>,
    pub address: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub space_type_label: Option<String>,
    pub is_public: Option<bool>,
}

pub fn classify_space_facility_type(
    name: &str,
    type_name: Option<&str>,
    areas: &[String],
) -> &'static str {
    let mut hay = normalize_pt_ascii(name);
    if let Some(t) = type_name {
        hay.push(' ');
        hay.push_str(&normalize_pt_ascii(t));
    }
    for a in areas {
        hay.push(' ');
        hay.push_str(&normalize_pt_ascii(a));
    }

    let sports_terms = [
        "ginasio",
        "estadio",
        "quadra",
        "poliesportiv",
        "esportiv",
        "pista de atletismo",
        "skate",
        "campo de futebol",
        "arena esportiva",
        "vila olimpica",
        "parque aquatico",
        "centro olimpico",
    ];
    if sports_terms.iter().any(|t| hay.contains(t)) {
        "sports_space"
    } else {
        "cultural_space"
    }
}

fn infer_managing_sphere(
    name: &str,
    owner_name: Option<&str>,
    is_public: Option<bool>,
) -> &'static str {
    let combined = format!(
        "{} {}",
        normalize_pt_ascii(name),
        owner_name.map(normalize_pt_ascii).unwrap_or_default()
    );
    if combined.contains("federal")
        || combined.contains("ministerio")
        || combined.contains("universidade federal")
        || combined.contains("iphan")
        || combined.contains("funarte")
    {
        return "federal";
    }
    if combined.contains("estadual") || combined.contains("estado ") || combined.contains("secult-")
    {
        return "state";
    }
    if is_public == Some(false)
        || combined.contains("associacao")
        || combined.contains("instituto")
        || combined.contains("ong ")
        || combined.contains("coletivo")
        || combined.contains("ponto de cultura")
    {
        return "community_nonprofit";
    }
    "municipal"
}

fn extract_string(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn extract_coords(item: &Value) -> (Option<f64>, Option<f64>) {
    let loc = match item.get("location") {
        Some(v) => v,
        None => return (None, None),
    };
    let lat = loc
        .get("latitude")
        .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse::<f64>().ok()));
    let lon = loc
        .get("longitude")
        .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse::<f64>().ok()));
    match (lat, lon) {
        (Some(la), Some(lo)) if (-35.0..=6.0).contains(&la) && (-75.0..=-32.0).contains(&lo) => {
            (Some(la), Some(lo))
        }
        _ => (None, None),
    }
}

pub fn parse_mapas_culturais_json_items(raw_json: &str) -> Result<Vec<CulturalSpaceRecord>, String> {
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("JSON Mapas Culturais inválido: {e}"))?;
    let arr = if let Some(list) = parsed.as_array() {
        list
    } else if let Some(list) = parsed.get("data").and_then(Value::as_array) {
        list
    } else {
        return Err(String::from("JSON Mapas Culturais não contém array raiz nem campo 'data'."));
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let ext_id = item
            .get("id")
            .and_then(|v| {
                v.as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_str().map(|s| s.trim().to_owned()))
            })
            .filter(|s| !s.is_empty());
        let Some(external_id) = ext_id else {
            continue;
        };
        let Some(name) = extract_string(item.get("name")) else {
            continue;
        };

        let type_name = item
            .get("type")
            .and_then(|t| t.get("name").or(Some(t)))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut areas: Vec<String> = Vec::new();
        if let Some(area_arr) = item
            .pointer("/terms/area")
            .and_then(Value::as_array)
            .or_else(|| item.get("areas").and_then(Value::as_array))
        {
            for a in area_arr {
                if let Some(s) = a.as_str() {
                    areas.push(s.to_owned());
                }
            }
        }

        let facility_type = classify_space_facility_type(&name, type_name.as_deref(), &areas);
        let is_public = item.get("isPublic").and_then(Value::as_bool).or_else(|| {
            item.get("esferaPublica")
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
        });
        let owner_name = item
            .pointer("/owner/name")
            .and_then(Value::as_str)
            .or_else(|| item.get("esferaPublica").and_then(Value::as_str));
        let managing_sphere = infer_managing_sphere(&name, owner_name, is_public);

        let uf = extract_string(item.get("En_Estado"))
            .or_else(|| extract_string(item.get("uf")))
            .map(|u| u.to_ascii_uppercase());
        let municipality = extract_string(item.get("En_Municipio"))
            .or_else(|| extract_string(item.get("municipio")));
        let bairro_raw =
            extract_string(item.get("En_Bairro")).or_else(|| extract_string(item.get("bairro")));
        let address =
            extract_string(item.get("endereco")).or_else(|| extract_string(item.get("En_Nome_Logradouro")));
        let (lat, lon) = extract_coords(item);

        out.push(CulturalSpaceRecord {
            external_id,
            name,
            facility_type,
            managing_sphere,
            uf,
            municipality,
            bairro_raw,
            address,
            lat,
            lon,
            space_type_label: type_name,
            is_public,
        });
    }
    Ok(out)
}

fn persist_municipality_spaces_db(
    db: &CivicSqlDb,
    mun: &TargetMunicipality,
    spaces: &[CulturalSpaceRecord],
    source_truncated: bool,
    payload_sha256: &str,
    source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize)> {
    let bairro_idx = BairroIndex::load_for_municipalities_db(db, &[mun.id.as_str()])?;
    db.in_transaction(|tx| {
        tx.execute(
            "DELETE FROM public_facilities
             WHERE source_name = 'mapas_culturais_minc'
               AND (
                 territory_id = ?1
                 OR territory_id IN (SELECT id FROM territories WHERE parent_id = ?1)
                 OR territory_id IN (
                     SELECT id FROM territories WHERE parent_id IN (SELECT id FROM territories WHERE parent_id = ?1)
                 )
               )",
            &[SqlParam::from(&mun.id)],
        )?;

        let mut inserted = 0_usize;
        let mut bairro_matches = 0_usize;
        for rec in spaces {
            let tid = bairro_idx.resolve(&mun.id, rec.bairro_raw.as_deref());
            if tid != mun.id {
                bairro_matches += 1;
            }
            let auth_id =
                find_managing_authority_for_domain_db(tx, &mun.id, "cultura_esporte_lazer");
            let fid = format!("fac-mc-{}-{}", mun.ibge7, rec.external_id);
            let meta = json!({
                "source": "Rede Mapas Culturais / MinC",
                "type": rec.space_type_label,
                "is_public": rec.is_public,
                "bairro_raw": rec.bairro_raw,
                "payload_sha256": payload_sha256,
            })
            .to_string();

            tx.execute(
                "INSERT INTO public_facilities
                 (id, territory_id, facility_type, managing_sphere, policy_domain_code, managing_authority_id, name, address, lat, lon, source_name, external_id, metadata_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'cultura_esporte_lazer', ?5, ?6, ?7, ?8, ?9, 'mapas_culturais_minc', ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                   territory_id = excluded.territory_id,
                   facility_type = excluded.facility_type,
                   managing_sphere = excluded.managing_sphere,
                   managing_authority_id = excluded.managing_authority_id,
                   name = excluded.name,
                   address = excluded.address,
                   lat = excluded.lat,
                   lon = excluded.lon,
                   metadata_json = excluded.metadata_json,
                   updated_at = excluded.updated_at",
                &[
                    SqlParam::from(&fid),
                    SqlParam::from(&tid),
                    SqlParam::from(rec.facility_type),
                    SqlParam::from(rec.managing_sphere),
                    SqlParam::from(auth_id),
                    SqlParam::from(&rec.name),
                    SqlParam::from(rec.address.as_deref()),
                    SqlParam::from(rec.lat),
                    SqlParam::from(rec.lon),
                    SqlParam::from(&rec.external_id),
                    SqlParam::from(&meta),
                    SqlParam::from(now),
                ],
            )?;
            inserted += 1;
        }

        let status = if spaces.is_empty() {
            "source_unavailable"
        } else {
            "ingested"
        };
        let detail = if spaces.is_empty() {
            "Codd A-mark (applicable_unknown): portal voluntário Mapas Culturais / MinC retornou 0 espaços cadastrados para este município (não prova ausência de equipamentos culturais)."
                .to_owned()
        } else {
            format!(
                "{} espaços culturais e esportivos oficiais indexados via Mapas Culturais / MinC ({} armazenados em public_facilities).",
                spaces.len(),
                inserted
            )
        };
        let prov_meta = ProvenanceMeta {
            source_total_records: Some(spaces.len() as i64),
            is_truncated: source_truncated,
            reference_period: None,
            is_provisional: false,
            budget_basis: None,
        };

        upsert_data_provenance_with_meta_db(
            tx,
            &mun.id,
            "B",
            "mapas_culturais",
            "MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)",
            status,
            Some(2025),
            inserted as i64,
            Some(source_url),
            Some(payload_sha256),
            &detail,
            now,
            &prov_meta,
        )?;

        Ok((inserted, bairro_matches))
    })
}

async fn fetch_uf_mapas_culturais(
    client: &reqwest::Client,
    uf: &str,
) -> Result<(Vec<CulturalSpaceRecord>, String, String, bool), String> {
    let mut all = Vec::new();
    let mut hasher_input = Vec::new();
    let uf_enc = percent_encode_query(uf);
    let first_url = format!(
        "{MAPAS_CULTURAIS_API_URL}?@select=id,name,type,location,endereco,En_Bairro,En_Municipio,En_Estado,terms,isPublic,esferaPublica&En_Estado=EQ({uf_enc})&@limit={PAGE_SIZE}&@page=1"
    );
    let mut truncated = true;

    for page in 1..=MAX_UF_PAGES {
        let url = format!(
            "{MAPAS_CULTURAIS_API_URL}?@select=id,name,type,location,endereco,En_Bairro,En_Municipio,En_Estado,terms,isPublic,esferaPublica&En_Estado=EQ({uf_enc})&@limit={PAGE_SIZE}&@page={page}"
        );
        let (status, body_bytes) = get_bytes_with_retry(client, &url, &[], 2)
            .await
            .map_err(|e| format!("Falha HTTP Mapas Culturais ({uf}): {e}"))?;
        if !(200..300).contains(&status) {
            return Err(format!("Mapas Culturais ({uf}) retornou status HTTP {status}"));
        }
        let body = String::from_utf8_lossy(&body_bytes);
        hasher_input.extend_from_slice(&body_bytes);
        let chunk = parse_mapas_culturais_json_items(&body)?;
        let n = chunk.len();
        all.extend(chunk);
        if n < PAGE_SIZE {
            truncated = false;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    }

    let digest = sha256_hex(&hasher_input);
    Ok((all, digest, first_url, truncated))
}

async fn fetch_municipality_mapas_culturais(
    client: &reqwest::Client,
    mun: &TargetMunicipality,
) -> Result<(Vec<CulturalSpaceRecord>, String, String, bool), String> {
    let mut all = Vec::new();
    let mut hasher_input = Vec::new();
    let mun_enc = percent_encode_query(&mun.name);
    let uf_enc = percent_encode_query(&mun.uf);
    let first_url = format!(
        "{MAPAS_CULTURAIS_API_URL}?@select=id,name,type,location,endereco,En_Bairro,En_Municipio,En_Estado,terms,isPublic,esferaPublica&En_Estado=EQ({uf_enc})&En_Municipio=ILIKE({mun_enc})&@limit={PAGE_SIZE}&@page=1"
    );
    let mut truncated = true;

    for page in 1..=20_usize {
        let url = format!(
            "{MAPAS_CULTURAIS_API_URL}?@select=id,name,type,location,endereco,En_Bairro,En_Municipio,En_Estado,terms,isPublic,esferaPublica&En_Estado=EQ({uf_enc})&En_Municipio=ILIKE({mun_enc})&@limit={PAGE_SIZE}&@page={page}"
        );
        let (status, body_bytes) = get_bytes_with_retry(client, &url, &[], 2)
            .await
            .map_err(|e| format!("Falha HTTP Mapas Culturais: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(format!("Mapas Culturais retornou status HTTP {status}"));
        }
        let body = String::from_utf8_lossy(&body_bytes);
        hasher_input.extend_from_slice(&body_bytes);
        let chunk = parse_mapas_culturais_json_items(&body)?;
        let n = chunk.len();
        all.extend(chunk);
        if n < PAGE_SIZE {
            truncated = false;
            break;
        }
    }

    let digest = sha256_hex(&hasher_input);
    Ok((all, digest, first_url, truncated))
}

pub fn import_mapas_culturais_json(
    db_path: &Path,
    json_path: &Path,
    uf_filter: Option<&str>,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    import_mapas_culturais_json_db(&db, json_path, uf_filter)
}

pub fn import_mapas_culturais_json_db(
    db: &CivicSqlDb,
    json_path: &Path,
    uf_filter: Option<&str>,
) -> StoreResult<AxisBSyncReport> {
    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;
    let raw = std::fs::read_to_string(json_path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao ler JSON Mapas Culturais '{}': {e}",
            json_path.display()
        ))
    })?;
    let digest = sha256_file(json_path)
        .unwrap_or_else(|_| sha256_hex(raw.as_bytes()));
    let all_spaces = parse_mapas_culturais_json_items(&raw)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao analisar JSON Mapas Culturais: {e}")))?;

    let mut by_mun_idx: HashMap<usize, Vec<CulturalSpaceRecord>> = HashMap::new();
    for rec in all_spaces {
        let Some(ref m_name) = rec.municipality else {
            continue;
        };
        if let Some(ref uf) = rec.uf {
            if let Some(m) = targets.get_by_uf_name(uf, m_name)
                && let Some(idx) = targets.by_ibge7.get(&m.ibge7).copied()
            {
                by_mun_idx.entry(idx).or_default().push(rec);
            }
        } else {
            // DEC-074: quando UF falta, aceita apenas correspondência única entre os municípios alvo
            let norm_m = normalize_pt_ascii(m_name);
            let matching_indices: Vec<usize> = targets
                .list
                .iter()
                .enumerate()
                .filter(|(_, m)| normalize_pt_ascii(&m.name) == norm_m)
                .map(|(idx, _)| idx)
                .collect();
            if matching_indices.len() == 1 {
                by_mun_idx
                    .entry(matching_indices[0])
                    .or_default()
                    .push(rec);
            }
        }
    }

    let now = utc_now_iso();
    let total_read = by_mun_idx.values().map(Vec::len).sum::<usize>();
    let mut rep = AxisBSyncReport {
        source_code: String::from("mapas_culturais"),
        source_label: String::from("MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)"),
        status: String::from("ingested"),
        source_url: String::from(MAPAS_CULTURAIS_API_URL),
        cache_path: Some(json_path.display().to_string()),
        payload_sha256: Some(digest.clone()),
        reference_year: Some(2025),
        uf_filter: uf_filter.map(|u| u.trim().to_ascii_uppercase()),
        records_read: total_read,
        facilities_upserted: 0,
        authorities_upserted: 0,
        community_orgs_upserted: 0,
        bairro_matches: 0,
        municipalities_ingested: 0,
        municipalities_measured_zero: 0,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: 0,
        detail: String::new(),
    };

    for (idx, spaces) in by_mun_idx {
        let mun = &targets.list[idx];
        let (ins, b_matches) = persist_municipality_spaces_db(
            db,
            mun,
            &spaces,
            false,
            &digest,
            MAPAS_CULTURAIS_API_URL,
            &now,
        )?;
        rep.municipalities_ingested += 1;
        rep.facilities_upserted += ins;
        rep.bairro_matches += b_matches;
    }
    rep.detail = format!(
        "Importação offline Mapas Culturais concluída: {} municípios, {} espaços indexados.",
        rep.municipalities_ingested, rep.facilities_upserted
    );

    Ok(rep)
}

pub async fn sync_mapas_culturais(
    db_path: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_mapas_culturais_db(&db, uf_filter, limit, online).await
}

pub async fn sync_mapas_culturais_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    db.init_schema()?;
    let targets: TargetMunicipalities = resolve_target_municipalities_db(db, uf_filter)?;
    let now = utc_now_iso();

    let selected: Vec<&TargetMunicipality> = match limit {
        Some(n) if n > 0 => targets.list.iter().take(n).collect(),
        _ => targets.list.iter().collect(),
    };

    let mut rep = AxisBSyncReport {
        source_code: String::from("mapas_culturais"),
        source_label: String::from("MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)"),
        status: if online {
            String::from("ingested")
        } else {
            String::from("connector_pending")
        },
        source_url: String::from(MAPAS_CULTURAIS_API_URL),
        cache_path: None,
        payload_sha256: None,
        reference_year: Some(2025),
        uf_filter: uf_filter.map(|u| u.trim().to_ascii_uppercase()),
        records_read: 0,
        facilities_upserted: 0,
        authorities_upserted: 0,
        community_orgs_upserted: 0,
        bairro_matches: 0,
        municipalities_ingested: 0,
        municipalities_measured_zero: 0,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: 0,
        detail: String::new(),
    };

    if !online {
        for mun in &selected {
            let detail =
                "Modo offline: execute `capiba-etl --online --sync-mapas-culturais` ou `--import-mapas-culturais <json>`.";
            upsert_data_provenance_with_meta_db(
                db,
                &mun.id,
                "B",
                "mapas_culturais",
                "MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)",
                "connector_pending",
                None,
                0,
                Some(MAPAS_CULTURAIS_API_URL),
                None,
                detail,
                &now,
                &ProvenanceMeta::default(),
            )?;
        }
        rep.detail = format!("{} municípios marcados como pendentes (modo offline).", selected.len());
        return Ok(rep);
    }

    let client = build_http_client(30)
        .map_err(|e| StoreError::BadRequest(format!("Erro HTTP client Mapas Culturais: {e}")))?;

    // Se houver poucos alvos explícitos (--limit <= 5), consulta por município; caso contrário,
    // pagina em lote por UF (<= 27 UFs) para cobrir centenas de cidades rapidamente.
    if selected.len() <= 5 {
        for mun in &selected {
            match fetch_municipality_mapas_culturais(&client, mun).await {
                Ok((spaces, digest, src_url, truncated)) => {
                    rep.records_read += spaces.len();
                    let (ins, b_matches) = persist_municipality_spaces_db(
                        db,
                        mun,
                        &spaces,
                        truncated,
                        &digest,
                        &src_url,
                        &now,
                    )?;
                    rep.bairro_matches += b_matches;
                    if spaces.is_empty() {
                        rep.municipalities_unavailable += 1;
                    } else {
                        rep.municipalities_ingested += 1;
                        rep.facilities_upserted += ins;
                    }
                }
                Err(err_msg) => {
                    rep.municipalities_unavailable += 1;
                    upsert_data_provenance_with_meta_db(
                        db,
                        &mun.id,
                        "B",
                        "mapas_culturais",
                        "MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)",
                        "source_unavailable",
                        None,
                        0,
                        Some(MAPAS_CULTURAIS_API_URL),
                        None,
                        &err_msg,
                        &now,
                        &ProvenanceMeta::default(),
                    )?;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        }
    } else {
        let mut by_uf: BTreeMap<String, Vec<&TargetMunicipality>> = BTreeMap::new();
        for mun in &selected {
            by_uf.entry(mun.uf.clone()).or_default().push(mun);
        }

        for (uf, uf_muns) in by_uf {
            match fetch_uf_mapas_culturais(&client, &uf).await {
                Ok((uf_spaces, digest, src_url, truncated)) => {
                    rep.records_read += uf_spaces.len();
                    let mut by_mun_name: HashMap<String, Vec<CulturalSpaceRecord>> = HashMap::new();
                    for rec in uf_spaces {
                        if let Some(ref m_name) = rec.municipality {
                            by_mun_name
                                .entry(normalize_pt_ascii(m_name))
                                .or_default()
                                .push(rec);
                        }
                    }
                    for mun in uf_muns {
                        let spaces = by_mun_name
                            .remove(&normalize_pt_ascii(&mun.name))
                            .unwrap_or_default();
                        let (ins, b_matches) = persist_municipality_spaces_db(
                            db,
                            mun,
                            &spaces,
                            truncated,
                            &digest,
                            &src_url,
                            &now,
                        )?;
                        rep.bairro_matches += b_matches;
                        if spaces.is_empty() {
                            rep.municipalities_unavailable += 1;
                        } else {
                            rep.municipalities_ingested += 1;
                            rep.facilities_upserted += ins;
                        }
                    }
                }
                Err(err_msg) => {
                    for mun in uf_muns {
                        rep.municipalities_unavailable += 1;
                        upsert_data_provenance_with_meta_db(
                            db,
                            &mun.id,
                            "B",
                            "mapas_culturais",
                            "MinC — Rede Mapas Culturais (Espaços Culturais e Esportivos)",
                            "source_unavailable",
                            None,
                            0,
                            Some(MAPAS_CULTURAIS_API_URL),
                            None,
                            &err_msg,
                            &now,
                            &ProvenanceMeta::default(),
                        )?;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    rep.detail = format!(
        "Alvo: {} municípios · Ingeridos: {} · Zero medido: {} · Indisponíveis: {} · Espaços: {}.",
        selected.len(),
        rep.municipalities_ingested,
        rep.municipalities_measured_zero,
        rep.municipalities_unavailable,
        rep.facilities_upserted
    );
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use crate::connectors::test_helpers::setup_axis_b_test_db;

    #[test]
    fn classifies_cultural_and_sports_spaces_and_imports_with_bairro_match() {
        let (base, db) = setup_axis_b_test_db("mapas_culturais");
        let fixture_path = base.join("mapas_campinas.json");
        let payload = json!([
            {
                "id": 9101,
                "name": "Teatro Municipal Castro Mendes",
                "type": { "id": 12, "name": "Teatro" },
                "En_Estado": "SP",
                "En_Municipio": "Campinas",
                "En_Bairro": "Cambuí",
                "endereco": "Rua Conselheiro Gomide, 62",
                "isPublic": true,
                "location": { "latitude": -22.898, "longitude": -47.054 },
                "terms": { "area": ["Teatro", "Música"] }
            },
            {
                "id": 9102,
                "name": "Ginásio Poliesportivo Taquaral",
                "type": { "id": 31, "name": "Centro Esportivo" },
                "En_Estado": "SP",
                "En_Municipio": "Campinas",
                "En_Bairro": "Barão Geraldo",
                "endereco": "Av. Heitor Penteado, 100",
                "isPublic": true,
                "location": { "latitude": -22.871, "longitude": -47.051 },
                "terms": { "area": ["Esporte e Lazer"] }
            },
            {
                "id": 9103,
                "name": "Ponto de Cultura Coletivo Sarau",
                "type": { "id": 5, "name": "Ponto de Cultura" },
                "En_Estado": "SP",
                "En_Municipio": "Campinas",
                "En_Bairro": "Bairro Inexistente XYZ",
                "isPublic": false
            }
        ]);
        std::fs::write(&fixture_path, payload.to_string()).expect("write fixture");

        let rep =
            import_mapas_culturais_json(&db, &fixture_path, Some("SP")).expect("import");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.facilities_upserted, 3);
        assert_eq!(rep.bairro_matches, 2);
        assert!(rep.payload_sha256.is_some());

        let conn = open_connection(&db).expect("open");
        let (ft1, tid1, sphere1): (String, String, String) = conn
            .query_row(
                "SELECT facility_type, territory_id, managing_sphere FROM public_facilities WHERE external_id = '9101'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("sel 9101");
        assert_eq!(ft1, "cultural_space");
        assert_eq!(tid1, "br-sp-campinas-ibgeb-3509502001");
        assert_eq!(sphere1, "municipal");

        let (ft2, tid2): (String, String) = conn
            .query_row(
                "SELECT facility_type, territory_id FROM public_facilities WHERE external_id = '9102'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("sel 9102");
        assert_eq!(ft2, "sports_space");
        assert_eq!(tid2, "br-sp-campinas-ibgeb-3509502002");

        let (ft3, tid3, sphere3): (String, String, String) = conn
            .query_row(
                "SELECT facility_type, territory_id, managing_sphere FROM public_facilities WHERE external_id = '9103'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("sel 9103");
        assert_eq!(ft3, "cultural_space");
        assert_eq!(tid3, "br-sp-campinas");
        assert_eq!(sphere3, "community_nonprofit");

        let (prov_st, prov_cnt): (String, i64) = conn
            .query_row(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-sp-campinas' AND source_code = 'mapas_culturais'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("sel prov");
        assert_eq!(prov_st, "ingested");
        assert_eq!(prov_cnt, 3);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn skips_ambiguous_homonyms_without_uf_and_accepts_unique_match() {
        let (base, db) = setup_axis_b_test_db("mapas_homonyms");
        let conn = open_connection(&db).expect("open");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br-mg', 'br', 'state', 'Minas Gerais', '31', '2026-01-01T00:00:00Z'),
             ('br-pb', 'br', 'state', 'Paraíba', '25', '2026-01-01T00:00:00Z'),
             ('br-mg-santa-luzia', 'br-mg', 'municipality', 'Santa Luzia', '3157807', '2026-01-01T00:00:00Z'),
             ('br-pb-santa-luzia', 'br-pb', 'municipality', 'Santa Luzia', '2513406', '2026-01-01T00:00:00Z');",
        )
        .expect("seed homonyms");
        drop(conn);

        let fixture_path = base.join("mapas_homonyms.json");
        let payload = json!([
            {
                "id": 9201,
                "name": "Casa de Cultura Homônima",
                "En_Municipio": "Santa Luzia"
            },
            {
                "id": 9202,
                "name": "Centro Cultural Único",
                "En_Municipio": "Campinas"
            }
        ]);
        std::fs::write(&fixture_path, payload.to_string()).expect("write");

        let rep = import_mapas_culturais_json(&db, &fixture_path, None).expect("import");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.facilities_upserted, 1);

        let conn = open_connection(&db).expect("open");
        let homonym_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM public_facilities WHERE external_id = '9201'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(homonym_cnt, 0);

        let unique_tid: String = conn
            .query_row(
                "SELECT territory_id FROM public_facilities WHERE external_id = '9202'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(unique_tid, "br-sp-campinas");

        let _ = std::fs::remove_dir_all(&base);
    }
}
