//! Conector Oficial SIPIA / MDHC — Conselhos Tutelares (Eixo B / Eixo F).

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::merge_official_channels_upsert_sql;
use crate::common::neighborhood_match::{
    BairroIndex, find_cmdca_for_municipality_db, resolve_target_municipalities_db, slugify,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, normalize_header_key, parse_brazil_coords,
    parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::AxisBSyncReport;
use crate::connectors::channels::is_official_brazilian_domain;

pub const SIPIA_DADOS_GOV_DATASET_URL: &str =
    "https://dados.gov.br/dados/api/publico/conjuntos-dados/sistema-de-informacao-para-a-infancia-e-adolescencia---modulo-conselho-tutelar---sipiact";
pub const SIPIA_PORTAL_URL: &str = "https://www.sipia.gov.br/";

// =========================================================================
// 4. SIPIA / MDHC — Conselhos Tutelares (`sipia_conselhos_tutelares`)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SipiaCtRecord {
    external_id: String,
    name: String,
    ibge_code: Option<String>,
    uf: String,
    municipio: String,
    address: Option<String>,
    bairro: Option<String>,
    cep: Option<String>,
    phone: Option<String>,
    email: Option<String>,
    website: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
}

const MAX_SIPIA_CSV_BYTES: u64 = 64 * 1024 * 1024;

fn parse_sipia_csv_reader<R: Read>(reader: R) -> StoreResult<Vec<SipiaCtRecord>> {
    let mut raw = Vec::new();
    let mut limited = reader.take(MAX_SIPIA_CSV_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut raw)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler CSV SIPIA: {e}")))?;
    if (raw.len() as u64) > MAX_SIPIA_CSV_BYTES {
        return Err(StoreError::BadRequest(format!(
            "CSV SIPIA excede o limite máximo de segurança ({MAX_SIPIA_CSV_BYTES} bytes)."
        )));
    }
    let text = decode_latin1_or_utf8(&raw);
    let mut lines = text.lines();
    let header_line = lines.next().unwrap_or("");
    let delim = detect_csv_delimiter(header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());
    let i_id = find_col(&["id_conselho", "co_conselho", "codigo", "id", "sipia_id"]);
    let i_name = find_col(&[
        "nome",
        "no_conselho",
        "conselho_tutelar",
        "denominacao",
        "nome_conselho",
    ]);
    let i_ibge = find_col(&["co_municipio", "codigo_ibge", "cod_ibge", "ibge", "ibge7"]);
    let i_uf = find_col(&["uf", "sg_uf", "estado"]);
    let i_mun = find_col(&["municipio", "no_municipio", "nome_municipio", "cidade"]);
    let i_end = find_col(&["endereco", "ds_endereco", "logradouro"]);
    let i_bai = find_col(&["bairro", "no_bairro"]);
    let i_cep = find_col(&["cep", "co_cep"]);
    let i_tel = find_col(&["telefone", "fone", "nu_telefone"]);
    let i_email = find_col(&["email", "e_mail", "email_institucional"]);
    let i_site = find_col(&["site", "url", "portal"]);
    let i_lat = find_col(&["latitude", "lat"]);
    let i_lon = find_col(&["longitude", "lon", "lng"]);

    let mut out = Vec::new();
    for (idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |col: Option<usize>| -> Option<String> {
            col.and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let uf = get(i_uf).unwrap_or_default().to_uppercase();
        let municipio = get(i_mun).unwrap_or_default();
        let ibge_code = get(i_ibge)
            .map(|s| s.chars().filter(|c| c.is_ascii_digit()).collect::<String>())
            .filter(|s| s.len() >= 6);
        let name = get(i_name).unwrap_or_else(|| {
            if !municipio.is_empty() {
                format!("Conselho Tutelar de {municipio}")
            } else {
                String::new()
            }
        });
        if name.is_empty() || (ibge_code.is_none() && (uf.len() != 2 || municipio.is_empty())) {
            continue;
        }
        let external_id = get(i_id).unwrap_or_else(|| {
            format!(
                "{}-{}",
                ibge_code.as_deref().unwrap_or(&slugify(&municipio)),
                idx + 1
            )
        });
        let (lat, lon) = parse_brazil_coords(get(i_lat).as_deref(), get(i_lon).as_deref());
        out.push(SipiaCtRecord {
            external_id,
            name,
            ibge_code,
            uf,
            municipio,
            address: get(i_end),
            bairro: get(i_bai),
            cep: get(i_cep),
            phone: get(i_tel),
            email: get(i_email),
            website: get(i_site),
            lat,
            lon,
        });
    }
    Ok(out)
}

fn parse_sipia_json_bytes(bytes: &[u8]) -> StoreResult<Vec<SipiaCtRecord>> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| StoreError::BadRequest(format!("JSON SIPIA inválido: {e}")))?;
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val
        .get("conselhos")
        .or_else(|| val.get("data"))
        .or_else(|| val.get("items"))
        .or_else(|| val.get("records"))
        .and_then(Value::as_array)
    {
        a
    } else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let get_str = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|&k| {
                item.get(k).and_then(|v| match v {
                    Value::String(s) => {
                        let t = s.trim();
                        if t.is_empty() { None } else { Some(t.to_owned()) }
                    }
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
            })
        };
        let ibge = get_str(&["co_municipio", "codigo_ibge", "cod_ibge", "ibge", "ibge7"])
            .map(|s| s.chars().filter(|c| c.is_ascii_digit()).collect::<String>())
            .filter(|s| s.len() >= 6);
        let uf = get_str(&["uf", "sg_uf", "estado"])
            .unwrap_or_default()
            .to_uppercase();
        let mun = get_str(&["municipio", "no_municipio", "cidade"]).unwrap_or_default();
        let Some(name) = get_str(&["nome", "no_conselho", "conselho_tutelar", "denominacao"]) else {
            continue;
        };
        let ext_id = get_str(&["id_conselho", "co_conselho", "codigo", "id"])
            .unwrap_or_else(|| format!("{}-{}", ibge.as_deref().unwrap_or("ct"), idx + 1));
        let (lat, lon) = parse_brazil_coords(
            get_str(&["latitude", "lat"]).as_deref(),
            get_str(&["longitude", "lon", "lng"]).as_deref(),
        );
        out.push(SipiaCtRecord {
            external_id: ext_id,
            name,
            ibge_code: ibge,
            uf,
            municipio: mun,
            address: get_str(&["endereco", "ds_endereco", "logradouro"]),
            bairro: get_str(&["bairro", "no_bairro"]),
            cep: get_str(&["cep", "co_cep"]),
            phone: get_str(&["telefone", "fone"]),
            email: get_str(&["email", "email_institucional"]),
            website: get_str(&["site", "url"]),
            lat,
            lon,
        });
    }
    Ok(out)
}

async fn try_download_sipia_official(
    client: &reqwest::Client,
    cache_dir: &Path,
) -> Result<(PathBuf, String, String), String> {
    // 1. URL oficial explicitamente configurada via variável de ambiente ou .env (validada .gov.br)
    if let Some(env_url) = capiba_store::env_file::get_env_var("CAPIBA_SIPIA_DUMP_URL")
    {
        if !is_official_brazilian_domain(&env_url) {
            return Err(String::from(
                "CAPIBA_SIPIA_DUMP_URL rejeitada: domínio fora da lista oficial (.gov.br/.leg.br/.mp.br/.jus.br).",
            ));
        }
        let ext = if env_url.to_lowercase().ends_with(".zip") {
            "zip"
        } else if env_url.to_lowercase().ends_with(".json") {
            "json"
        } else {
            "csv"
        };
        let dest = cache_dir.join(format!("sipia_conselhos_tutelares.{ext}"));
        let (u, h) = stream_download_to_cache(client, &[env_url.trim()], &dest).await?;
        return Ok((dest, u, h));
    }

    // 2. Portal Brasileiro de Dados Abertos (dados.gov.br v2 — requer chave-api-dados-abertos)
    if let Some(api_key) = capiba_store::env_file::get_env_var("DADOS_GOV_API_KEY")
    {
        let resp = client
            .get(SIPIA_DADOS_GOV_DATASET_URL)
            .header("chave-api-dados-abertos", api_key.trim())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("Erro HTTP dados.gov.br SIPIA: {e}"))?;
        if resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && let Some(resources) = val.get("recursos").and_then(Value::as_array)
        {
            for res in resources {
                let Some(link) = res
                    .get("link")
                    .or_else(|| res.get("url"))
                    .and_then(Value::as_str)
                    .filter(|u| is_official_brazilian_domain(u))
                else {
                    continue;
                };
                let fmt = res
                    .get("formato")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase();
                if fmt.contains("csv") || fmt.contains("json") || fmt.contains("zip") {
                    let ext = if fmt.contains("zip") {
                        "zip"
                    } else if fmt.contains("json") {
                        "json"
                    } else {
                        "csv"
                    };
                    let dest = cache_dir.join(format!("sipia_dados_gov.{ext}"));
                    if let Ok((u, h)) = stream_download_to_cache(client, &[link], &dest).await {
                        return Ok((dest, u, h));
                    }
                }
            }
        }
    }

    // 3. Diagnóstico honesto das fontes públicas oficiais do MDHC/SIPIA
    let dg_status = client
        .get(SIPIA_DADOS_GOV_DATASET_URL)
        .send()
        .await
        .map(|r| format!("HTTP {}", r.status()))
        .unwrap_or_else(|e| format!("erro de rede ({e})"));
    let sipia_status = client
        .get(SIPIA_PORTAL_URL)
        .send()
        .await
        .map(|r| format!("HTTP {}", r.status()))
        .unwrap_or_else(|e| format!("indisponível ({e})"));

    Err(format!(
        "Fontes oficiais SIPIA/MDHC sem acesso público anônimo no momento (www.sipia.gov.br: {sipia_status}; dados.gov.br SIPIA-CT: {dg_status} — requer DADOS_GOV_API_KEY ou dump oficial CSV/JSON em data/raw/sipia/). Zero dado sintético gerado."
    ))
}

/// Sincroniza Conselhos Tutelares reais (SIPIA / MDHC) em `authority_units` (`tutelary_council`),
/// `authority_territories` e `public_facilities` (`ct_headquarters`), com cache em `data/raw/sipia/`.
/// Nunca gera Conselhos Tutelares sintéticos quando a fonte oficial está indisponível.
#[cfg(feature = "sqlite")]
pub async fn sync_sipia_cts(
    db_path: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_sipia_cts_db(&db, raw_cache_dir, uf_filter, online).await
}

pub async fn sync_sipia_cts_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "sipia");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache SIPIA: {e}")))?;

    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;

    let source_label = "MDHC — SIPIA / Cadastro Nacional de Conselhos Tutelares";

    let mut cached_file: Option<PathBuf> = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.metadata().map(|m| m.len() > 0).unwrap_or(false)
                && matches!(
                    p.extension().and_then(|s| s.to_str()).map(str::to_lowercase).as_deref(),
                    Some("csv" | "json" | "zip")
                )
        })
        .max_by_key(|p| p.metadata().map(|m| m.len()).unwrap_or(0));

    let mut used_url = String::from(SIPIA_PORTAL_URL);
    let mut payload_hash: Option<String> = None;
    let mut unavail_reason = format!(
        "Modo offline sem dump oficial SIPIA/MDHC em {}. Zero dado sintético gerado.",
        cache_dir.display()
    );

    if let Some(ref p) = cached_file {
        payload_hash = Some(sha256_file(p)?);
    } else if online
        && let Ok(client) = build_http_client(15)
    {
        match try_download_sipia_official(&client, &cache_dir).await {
            Ok((path, url, hash)) => {
                cached_file = Some(path);
                used_url = url;
                payload_hash = Some(hash);
            }
            Err(reason) => {
                unavail_reason = reason;
            }
        }
    }

    let now = utc_now_iso();

    let Some(ref data_path) = cached_file else {
        db.in_transaction(|tx| {
            for m in &targets.list {
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "sipia_conselhos_tutelares",
                    source_label,
                    "source_unavailable",
                    None,
                    0,
                    Some(SIPIA_PORTAL_URL),
                    None,
                    &unavail_reason,
                    &now,
                )?;
            }
            Ok(())
        })?;
        return Ok(AxisBSyncReport {
            source_code: String::from("sipia_conselhos_tutelares"),
            source_label: String::from(source_label),
            status: String::from("source_unavailable"),
            source_url: String::from(SIPIA_PORTAL_URL),
            cache_path: None,
            payload_sha256: None,
            reference_year: None,
            uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
            records_read: 0,
            facilities_upserted: 0,
            authorities_upserted: 0,
            community_orgs_upserted: 0,
            bairro_matches: 0,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_inapplicable: 0,
            municipalities_omission_verified: 0,
            municipalities_unavailable: targets.list.len(),
            detail: unavail_reason,
        });
    };

    let ext = data_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let records: Vec<SipiaCtRecord> = if ext == "json" {
        let bytes = std::fs::read(data_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler JSON SIPIA: {e}")))?;
        parse_sipia_json_bytes(&bytes)?
    } else if ext == "zip" {
        let zf = File::open(data_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir ZIP SIPIA: {e}")))?;
        let mut archive = crate::common::zip::open_zip_archive(zf, "SIPIA")?;
        let mut collected = Vec::new();
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP SIPIA: {e}")))?;
            let nm = entry
                .name()
                .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP SIPIA inválido: {e}")))?
                .to_lowercase();
            if nm.ends_with(".csv") {
                collected.extend(parse_sipia_csv_reader(entry)?);
            } else if nm.ends_with(".json") {
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| StoreError::BadRequest(format!("Erro leitura JSON ZIP SIPIA: {e}")))?;
                collected.extend(parse_sipia_json_bytes(&buf)?);
            }
        }
        collected
    } else {
        let f = File::open(data_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir CSV SIPIA: {e}")))?;
        parse_sipia_csv_reader(f)?
    };

    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_index = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let mut cmdca_by_mun: HashMap<String, Option<String>> = HashMap::new();
    for m in &targets.list {
        cmdca_by_mun.insert(m.id.clone(), find_cmdca_for_municipality_db(db, &m.id));
    }

    let (
        authorities_upserted,
        facilities_upserted,
        bairro_matches,
        muns_ingested,
        muns_unavailable,
    ) = db.in_transaction(|tx| {
        let mut authorities_upserted = 0_usize;
        let mut facilities_upserted = 0_usize;
        let mut bairro_matches = 0_usize;
        let mut count_by_mun: HashMap<String, usize> = HashMap::new();

        let channels_merge_sql =
            merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
        let auth_upsert_sql = format!(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, escalation_target_id, sla_days,
                policy_domain_code, official_channels_json, active, created_at
             ) VALUES (?1, ?2, ?3, 'participatory_council', 'tutelary_council', 'sub_municipal',
                       1, ?2, 15, 'infancia_juventude', ?4, 1, ?5)
             ON CONFLICT(id) DO UPDATE SET
                parent_unit_id = COALESCE(excluded.parent_unit_id, authority_units.parent_unit_id),
                name = excluded.name,
                policy_domain_code = 'infancia_juventude',
                official_channels_json = {channels_merge_sql},
                active = 1"
        );

        for ct in &records {
            let mun = ct
                .ibge_code
                .as_deref()
                .and_then(|c| targets.get_by_ibge(c))
                .or_else(|| targets.get_by_uf_name(&ct.uf, &ct.municipio));
            let Some(mun) = mun else {
                continue;
            };

            let resolved_tid = bairro_index.resolve(&mun.id, ct.bairro.as_deref());
            if resolved_tid != mun.id {
                bairro_matches += 1;
            }

            let slug_ext = slugify(&ct.external_id);
            let auth_id = format!("ct-sipia-{slug_ext}");
            let fac_id = format!("fac-sipia-ct-{slug_ext}");
            let cmdca_parent = cmdca_by_mun.get(&mun.id).and_then(|o| o.as_deref());

            // Validação estrita Eixo F: e-mail/site só entra em official_channels se for domínio oficial BR
            let mut channels = BTreeMap::<&str, Value>::new();
            channels.insert("source", json!("MDHC / SIPIA-CT"));
            if let Some(ref p) = ct.phone {
                channels.insert("phone", json!(p));
            }
            if let Some(ref em) = ct.email
                && is_official_brazilian_domain(em)
            {
                channels.insert("email", json!(em));
            }
            if let Some(ref site) = ct.website
                && is_official_brazilian_domain(site)
            {
                channels.insert("portal", json!(site));
            }
            let channels_json =
                serde_json::to_string(&channels).unwrap_or_else(|_| String::from("{}"));

            tx.execute(
                &auth_upsert_sql,
                &[
                    SqlParam::from(&auth_id),
                    SqlParam::from(cmdca_parent),
                    SqlParam::from(&ct.name),
                    SqlParam::from(&channels_json),
                    SqlParam::from(&now),
                ],
            )?;
            authorities_upserted += 1;

            tx.execute(
                "INSERT INTO authority_territories (
                    authority_unit_id, territory_id, coverage_role
                 ) VALUES (?1, ?2, ?3)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(&auth_id),
                    SqlParam::from(&mun.id),
                    SqlParam::from("primary"),
                ],
            )?;
            if resolved_tid != mun.id {
                tx.execute(
                    "INSERT INTO authority_territories (
                        authority_unit_id, territory_id, coverage_role
                     ) VALUES (?1, ?2, ?3)
                     ON CONFLICT DO NOTHING",
                    &[
                        SqlParam::from(&auth_id),
                        SqlParam::from(&resolved_tid),
                        SqlParam::from("headquarters"),
                    ],
                )?;
            }

            let addr = ct.address.clone().unwrap_or_else(|| {
                if let Some(ref b) = ct.bairro {
                    format!("{b} — {}/{}", mun.name, mun.uf)
                } else {
                    format!("{}/{} (SIPIA/MDHC)", mun.name, mun.uf)
                }
            });
            let meta = json!({
                "sipia_id": ct.external_id,
                "bairro_raw": ct.bairro,
                "cep": ct.cep,
                "telefone": ct.phone,
                "source_url": used_url,
            })
            .to_string();

            tx.execute(
                "INSERT INTO public_facilities (
                    id, territory_id, facility_type, managing_sphere, policy_domain_code,
                    managing_authority_id, name, address, lat, lon, source_name, external_id,
                    metadata_json, updated_at
                 ) VALUES (?1, ?2, 'ct_headquarters', 'sub_municipal', 'infancia_juventude',
                           ?3, ?4, ?5, ?6, ?7, 'MDHC — SIPIA Conselhos Tutelares (Oficial)', ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                    territory_id = excluded.territory_id,
                    managing_authority_id = excluded.managing_authority_id,
                    name = excluded.name,
                    address = COALESCE(excluded.address, public_facilities.address),
                    lat = COALESCE(excluded.lat, public_facilities.lat),
                    lon = COALESCE(excluded.lon, public_facilities.lon),
                    source_name = excluded.source_name,
                    external_id = excluded.external_id,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at",
                &[
                    SqlParam::from(&fac_id),
                    SqlParam::from(&resolved_tid),
                    SqlParam::from(&auth_id),
                    SqlParam::from(&ct.name),
                    SqlParam::from(&addr),
                    SqlParam::from(ct.lat),
                    SqlParam::from(ct.lon),
                    SqlParam::from(&ct.external_id),
                    SqlParam::from(&meta),
                    SqlParam::from(&now),
                ],
            )?;
            facilities_upserted += 1;
            *count_by_mun.entry(mun.id.clone()).or_insert(0) += 1;
        }

        let mut muns_ingested = 0_usize;
        let mut muns_unavailable = 0_usize;

        for m in &targets.list {
            let cnt = count_by_mun.get(&m.id).copied().unwrap_or(0);
            if cnt > 0 {
                muns_ingested += 1;
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "sipia_conselhos_tutelares",
                    source_label,
                    "ingested",
                    Some(2026),
                    cnt as i64,
                    Some(&used_url),
                    payload_hash.as_deref(),
                    &format!(
                        "{cnt} Conselhos Tutelares reais (SIPIA/MDHC) sincronizados em authority_units e public_facilities."
                    ),
                    &now,
                )?;
            } else {
                // DEC-062: Codd A-mark (ECA art. 132 exige Conselho Tutelar em todo município; ausência no dump é sub-registro cadastral)
                muns_unavailable += 1;
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "sipia_conselhos_tutelares",
                    source_label,
                    "source_unavailable",
                    None,
                    0,
                    Some(&used_url),
                    payload_hash.as_deref(),
                    "Codd A-mark (applicable_unknown): município sem registro na base SIPIA/MDHC (ECA art. 132 prevê Conselho Tutelar em cada município; sub-registro cadastral, não zero medido).",
                    &now,
                )?;
            }
        }

        Ok((
            authorities_upserted,
            facilities_upserted,
            bairro_matches,
            muns_ingested,
            muns_unavailable,
        ))
    })?;

    let status = if muns_ingested > 0 {
        "ingested"
    } else {
        "source_unavailable"
    };

    Ok(AxisBSyncReport {
        source_code: String::from("sipia_conselhos_tutelares"),
        source_label: String::from(source_label),
        status: String::from(status),
        source_url: used_url,
        cache_path: Some(data_path.display().to_string()),
        payload_sha256: payload_hash,
        reference_year: Some(2026),
        uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
        records_read: records.len(),
        facilities_upserted,
        authorities_upserted,
        community_orgs_upserted: 0,
        bairro_matches,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: 0,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: muns_unavailable,
        detail: format!(
            "{facilities_upserted} sedes e {authorities_upserted} autoridades de Conselhos Tutelares reais sincronizadas em {muns_ingested} municípios ({bairro_matches} vinculadas a bairros oficiais IBGE)."
        ),
    })
}



#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use crate::connectors::test_helpers::setup_axis_b_test_db;

    #[tokio::test]
    async fn sync_sipia_cts_honest_unavailable_and_real_dump_ingestion() {
        let (base, db) = setup_axis_b_test_db("sipia");
        let raw_dir = base.join("raw");

        // 1. Sem arquivo em data/raw/sipia/ e offline => source_unavailable (ZERO dado sintético)
        let rep_unavail = sync_sipia_cts(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sipia unavail");
        assert_eq!(rep_unavail.status, "source_unavailable");
        assert_eq!(rep_unavail.facilities_upserted, 0);
        assert_eq!(rep_unavail.authorities_upserted, 0);
        assert_eq!(rep_unavail.municipalities_unavailable, 1);

        // 2. Com dump oficial CSV em data/raw/sipia/ => ingere authority_units + public_facilities
        let sipia_dir = raw_dir.join("sipia");
        std::fs::write(
            sipia_dir.join("conselhos_tutelares_sp.csv"),
            "co_conselho;nome;co_municipio;sg_uf;municipio;endereco;bairro;cep;telefone;email\n\
             350950201;Conselho Tutelar Leste Campinas;3509502;SP;Campinas;Rua Maria Monteiro, 500;Cambuí;13025-151;(19) 3251-1234;ct.leste@campinas.sp.gov.br\n",
        )
        .expect("write sipia csv");

        let rep_ok = sync_sipia_cts(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sipia ok");
        assert_eq!(rep_ok.status, "ingested");
        assert_eq!(rep_ok.authorities_upserted, 1);
        assert_eq!(rep_ok.facilities_upserted, 1);
        assert_eq!(rep_ok.bairro_matches, 1);

        let conn = open_connection(&db).expect("open");
        let (uk, ch): (String, String) = conn
            .query_row(
                "SELECT unit_kind, official_channels_json FROM authority_units WHERE id = 'ct-sipia-350950201'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("ct auth");
        assert_eq!(uk, "tutelary_council");
        assert!(ch.contains("ct.leste@campinas.sp.gov.br"));

        let (ft, tid, auth_fk): (String, String, Option<String>) = conn
            .query_row(
                "SELECT facility_type, territory_id, managing_authority_id FROM public_facilities WHERE id = 'fac-sipia-ct-350950201'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("ct fac");
        assert_eq!(ft, "ct_headquarters");
        assert_eq!(tid, "br-sp-campinas-ibgeb-3509502001");
        assert_eq!(auth_fk.as_deref(), Some("ct-sipia-350950201"));

        // Execução nacional com dump sem CT para Recife -> source_unavailable (Codd A-mark, ECA art. 132)
        let rep_all = sync_sipia_cts(&db, &raw_dir, None, false)
            .await
            .expect("sipia all");
        assert_eq!(rep_all.municipalities_ingested, 1);
        assert_eq!(rep_all.municipalities_measured_zero, 0);
        assert_eq!(rep_all.municipalities_unavailable, 1);
        assert_eq!(rep_all.municipalities_omission_verified, 0);
        let rec_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'sipia_conselhos_tutelares'",
                [],
                |r| r.get(0),
            )
            .expect("rec sipia status");
        assert_eq!(rec_status, "source_unavailable");

        let _ = std::fs::remove_dir_all(&base);
    }

}
