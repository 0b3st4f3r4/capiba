//! Conector Oficial Mapa das OSCs / IPEA (Eixo B: Organizações da Sociedade Civil com CNPJ).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::neighborhood_match::{
    BairroIndex, TargetMunicipalities, TargetMunicipality, resolve_target_municipalities_db,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, normalize_cnpj_digits, parse_brazil_coords,
    parse_delimited_line,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::AxisBSyncReport;

pub const MAPA_OSC_BASE_PAGE_URL: &str = "https://mapaosc.ipea.gov.br/base-dados";
pub const MAPA_OSC_DEFAULT_CSV_URL: &str =
    "https://mapaosc.ipea.gov.br/download/20260806_MOSC_baseDivulgacao.csv";
pub const MAPA_OSC_API_BASE: &str = "https://mapaosc.ipea.gov.br/api/api";

/// Limite explícito de OSCs indexadas em `public_facilities` por município (amostragem priorizada
/// para preservar latência; quando `indexed < total_active`, `territory_data_provenance` registra
/// `source_total_records = total_active` e `is_truncated = 1` — zero truncamento silencioso).
const MAX_OSCS_PER_MUNICIPALITY: usize = 200;

/// Limite de OSCs cívicas pré-cadastradas como `pending` em `community_orgs` por município.
const MAX_PRE_REGISTERED_ORGS_PER_MUN: usize = 15;

/// Limite explícito de consultas detalhadas via API REST do Mapa das OSCs por município no modo fallback
/// (`territory_data_provenance` marca `is_truncated = 1` sempre que `total_geo > MAX_MAPA_OSC_API_SAMPLE_PER_MUN`).
const MAX_MAPA_OSC_API_SAMPLE_PER_MUN: usize = 30;

// =========================================================================
// 2. Mapa das OSCs / IPEA (`mapa_oscs_ipea`)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OscRecord {
    cnpj: String,
    razao_social: String,
    nome_fantasia: Option<String>,
    ibge7: String,
    uf: String,
    address: Option<String>,
    bairro_raw: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    cnae: Option<String>,
    natureza_juridica: Option<String>,
    dt_fundacao: Option<String>,
    policy_domain: String,
    areas: Vec<String>,
    civic_priority: u8, // maior = maior relevância para rede de proteção/direitos
}

fn extract_bairro_from_osc_address(addr: &str, mun_name: &str) -> Option<String> {
    // Formato típico MOSC CSV:
    // "RUA SETE DE ABRIL105, CONJ. 1 D, CENTRO, São Paulo, SP, 01043000"
    let parts: Vec<&str> = addr
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 3 {
        return None;
    }
    let norm_mun = normalize_pt_ascii(mun_name);
    for (idx, part) in parts.iter().enumerate() {
        if idx >= 1 && normalize_pt_ascii(part) == norm_mun {
            let candidate = parts[idx - 1];
            let norm_c = normalize_pt_ascii(candidate);
            if !norm_c.is_empty()
                && !norm_c.starts_with("rua ")
                && !norm_c.starts_with("av ")
                && !norm_c.starts_with("avenida ")
                && !norm_c.starts_with("praca ")
                && !norm_c.starts_with("travessa ")
                && !norm_c.starts_with("rodovia ")
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn discover_mapa_osc_csv_url(html: &str) -> Option<String> {
    let needle = "MOSC_baseDivulgacao.csv";
    let pos = html.find(needle)?;
    let prefix = &html[..pos + needle.len()];
    let href_start = prefix.rfind("href=\"").map(|i| i + 6)?;
    let raw_href = &prefix[href_start..];
    if raw_href.starts_with("http://") || raw_href.starts_with("https://") {
        Some(raw_href.to_owned())
    } else if raw_href.starts_with('/') {
        Some(format!("https://mapaosc.ipea.gov.br{raw_href}"))
    } else {
        Some(format!("https://mapaosc.ipea.gov.br/{raw_href}"))
    }
}

struct ParsedOscCsv {
    rows_read: usize,
    total_active_by_mun: HashMap<String, usize>,
    selected_by_mun: HashMap<String, Vec<OscRecord>>,
}

fn parse_mapa_osc_csv_streaming(
    csv_path: &Path,
    targets: &TargetMunicipalities,
) -> StoreResult<ParsedOscCsv> {
    let file = File::open(csv_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir CSV OSCs {}: {e}", csv_path.display())))?;
    let mut reader = BufReader::with_capacity(131_072, file);
    let mut raw_header = Vec::new();
    reader
        .read_until(b'\n', &mut raw_header)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV OSCs: {e}")))?;
    let header_line = decode_latin1_or_utf8(&raw_header);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line.trim_end(), delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| {
            (
                h.trim()
                    .trim_start_matches('\u{feff}')
                    .to_lowercase(),
                i,
            )
        })
        .collect();

    let col = |name: &str| headers.get(name).copied();
    let (Some(i_cnpj), Some(i_razao), Some(i_mun)) = (
        col("cnpj").or_else(|| col("cd_identificador_osc")),
        col("tx_razao_social_osc").or_else(|| col("razao_social")),
        col("cd_municipio"),
    ) else {
        return Err(StoreError::BadRequest(String::from(
            "Colunas obrigatórias (cnpj, tx_razao_social_osc, cd_municipio) ausentes no CSV do Mapa das OSCs.",
        )));
    };
    let i_fantasia = col("tx_nome_fantasia_osc");
    let i_nat = col("natureza_juridica");
    let i_sit = col("situacao_cadastral");
    let i_rem = col("removida_do_mosc");
    let i_fund = col("dt_fundacao_osc");
    let i_end = col("tx_endereco_completo");
    let i_bai = col("tx_bairro");
    let i_uf = col("uf_sigla");
    let i_lon = col("longitude");
    let i_lat = col("latitude");
    let i_cnae = col("cnae");
    let i_a_assist = col("area_assistencia_social");
    let i_a_dir = col("area_desenvolvimento_e_defesa_de_direitos_e_interesses");
    let i_a_educ = col("area_educacao_e_pesquisa");
    let i_a_saude = col("area_saude");
    let i_a_cult = col("area_cultura_e_recreacao");
    let i_a_rel = col("area_religiao");

    let mut rows_read = 0_usize;
    let mut total_active_by_mun: HashMap<String, usize> = HashMap::new();
    let mut selected_by_mun: HashMap<String, Vec<OscRecord>> = HashMap::new();

    let mut raw_buf = Vec::with_capacity(1024);
    loop {
        raw_buf.clear();
        let n = reader
            .read_until(b'\n', &mut raw_buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha CSV OSCs: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_latin1_or_utf8(&raw_buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        rows_read += 1;
        let cols = parse_delimited_line(trimmed, delim);

        let cd_mun = cols.get(i_mun).map(String::as_str).unwrap_or("").trim();
        let Some(mun) = targets.get_by_ibge(cd_mun) else {
            continue;
        };

        // Filtra estritamente OSCs ativas e não removidas do MOSC
        if let Some(is) = i_sit {
            let sit = normalize_pt_ascii(cols.get(is).map(String::as_str).unwrap_or(""));
            if !sit.is_empty() && sit != "ativa" && sit != "2" {
                continue;
            }
        }
        if let Some(ir) = i_rem {
            let rem = normalize_pt_ascii(cols.get(ir).map(String::as_str).unwrap_or(""));
            if rem == "sim" || rem == "true" || rem == "1" {
                continue;
            }
        }

        let Some(cnpj) = cols.get(i_cnpj).and_then(|s| normalize_cnpj_digits(s)) else {
            continue;
        };
        let razao = cols.get(i_razao).map(String::as_str).unwrap_or("").trim();
        if razao.is_empty() {
            continue;
        }

        *total_active_by_mun.entry(mun.id.clone()).or_insert(0) += 1;

        let flag = |idx: Option<usize>| -> bool {
            idx.and_then(|i| cols.get(i))
                .map(|s| s.trim())
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("sim"))
        };

        let a_dir = flag(i_a_dir);
        let a_assist = flag(i_a_assist);
        let a_educ = flag(i_a_educ);
        let a_saude = flag(i_a_saude);
        let a_cult = flag(i_a_cult);
        let a_rel = flag(i_a_rel);

        let mut areas = Vec::new();
        if a_dir {
            areas.push(String::from("desenvolvimento_e_defesa_de_direitos"));
        }
        if a_assist {
            areas.push(String::from("assistencia_social"));
        }
        if a_educ {
            areas.push(String::from("educacao_e_pesquisa"));
        }
        if a_saude {
            areas.push(String::from("saude"));
        }
        if a_cult {
            areas.push(String::from("cultura_e_recreacao"));
        }

        let policy_domain = if a_assist {
            "assistencia_social"
        } else if a_dir {
            "infancia_juventude"
        } else if a_educ {
            "educacao"
        } else if a_saude {
            "saude"
        } else if a_cult {
            "cultura_esporte_lazer"
        } else {
            "assistencia_social"
        };

        let (lat, lon) = parse_brazil_coords(
            i_lat.and_then(|i| cols.get(i)).map(String::as_str),
            i_lon.and_then(|i| cols.get(i)).map(String::as_str),
        );
        let address = i_end
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let bairro_raw = i_bai
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                address
                    .as_deref()
                    .and_then(|a| extract_bairro_from_osc_address(a, &mun.name))
            });

        let mut priority: u8 = 0;
        if a_dir {
            priority += 4;
        }
        if a_assist {
            priority += 3;
        }
        if a_educ || a_saude || a_cult {
            priority += 2;
        }
        if bairro_raw.is_some() {
            priority += 1;
        }
        if a_rel && areas.is_empty() {
            priority = 0;
        }

        let fantasia = i_fantasia
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let bucket = selected_by_mun.entry(mun.id.clone()).or_default();
        bucket.push(OscRecord {
            cnpj,
            razao_social: razao.to_owned(),
            nome_fantasia: fantasia,
            ibge7: mun.ibge7.clone(),
            uf: i_uf
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_uppercase())
                .filter(|s| s.len() == 2)
                .unwrap_or_else(|| mun.uf.clone()),
            address,
            bairro_raw,
            lat,
            lon,
            cnae: i_cnae
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            natureza_juridica: i_nat
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            dt_fundacao: i_fund
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            policy_domain: String::from(policy_domain),
            areas,
            civic_priority: priority,
        });
        if bucket.len() >= MAX_OSCS_PER_MUNICIPALITY * 2 {
            bucket.sort_by(|a, b| {
                b.civic_priority
                    .cmp(&a.civic_priority)
                    .then_with(|| a.cnpj.cmp(&b.cnpj))
            });
            bucket.truncate(MAX_OSCS_PER_MUNICIPALITY);
        }
    }

    for bucket in selected_by_mun.values_mut() {
        bucket.sort_by(|a, b| {
            b.civic_priority
                .cmp(&a.civic_priority)
                .then_with(|| a.cnpj.cmp(&b.cnpj))
        });
        bucket.truncate(MAX_OSCS_PER_MUNICIPALITY);
    }

    Ok(ParsedOscCsv {
        rows_read,
        total_active_by_mun,
        selected_by_mun,
    })
}

async fn fetch_oscs_ipea_api_for_mun(
    client: &reqwest::Client,
    mun: &TargetMunicipality,
    cache_dir: &Path,
) -> Result<(usize, Vec<OscRecord>, String), String> {
    let cache_file = cache_dir.join(format!("api_{}.json", mun.ibge7));
    if cache_file.exists()
        && let Ok(raw) = std::fs::read(&cache_file)
        && let Ok(val) = serde_json::from_slice::<Value>(&raw)
        && let Some(total) = val.get("total_geo").and_then(Value::as_u64)
        && let Ok(recs) = serde_json::from_value::<Vec<OscRecord>>(
            val.get("records").cloned().unwrap_or_else(|| json!([])),
        )
    {
        return Ok((total as usize, recs, sha256_hex(&raw)));
    }

    let geo_url = format!("{MAPA_OSC_API_BASE}/geo/oscs/municipio/{}", mun.ibge7);
    let resp = client
        .get(&geo_url)
        .send()
        .await
        .map_err(|e| format!("Erro API Mapa OSC geo {}: {e}", mun.ibge7))?;
    if !resp.status().is_success() {
        return Err(format!("API Mapa OSC geo {} HTTP {}", mun.ibge7, resp.status()));
    }
    let geo_arr: Vec<Value> = resp
        .json()
        .await
        .map_err(|e| format!("JSON inválido Mapa OSC geo {}: {e}", mun.ibge7))?;
    let total_geo = geo_arr.len();

    let mut records = Vec::new();
    for item in geo_arr.into_iter().take(MAX_MAPA_OSC_API_SAMPLE_PER_MUN) {
        let Some(id_osc) = item.get("id_osc").and_then(Value::as_i64) else {
            continue;
        };
        let (lat, lon) = parse_brazil_coords(
            item.get("geo_lat").and_then(Value::as_str),
            item.get("geo_lng").and_then(Value::as_str),
        );
        let u_cab = format!("{MAPA_OSC_API_BASE}/osc/cabecalho/{id_osc}");
        let u_ger = format!("{MAPA_OSC_API_BASE}/osc/dados_gerais/{id_osc}");
        let (r_cab, r_ger) = tokio::join!(client.get(&u_cab).send(), client.get(&u_ger).send());
        let Ok(rc) = r_cab else { continue };
        let Ok(rg) = r_ger else { continue };
        if !rc.status().is_success() || !rg.status().is_success() {
            continue;
        }
        let Ok(cab) = rc.json::<Value>().await else { continue };
        let Ok(ger) = rg.json::<Value>().await else { continue };

        let Some(cnpj) = cab
            .get("cd_identificador_osc")
            .and_then(Value::as_str)
            .and_then(normalize_cnpj_digits)
        else {
            continue;
        };
        let Some(razao) = cab
            .get("tx_razao_social_osc")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let fantasia = ger
            .get("tx_nome_fantasia_osc")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let bairro = ger
            .get("tx_bairro")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let end = match (
            ger.get("tx_endereco").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
            ger.get("nr_localizacao").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
            bairro.as_deref(),
        ) {
            (Some(l), Some(n), Some(b)) => Some(format!("{l}, {n} — {b}")),
            (Some(l), None, Some(b)) => Some(format!("{l} — {b}")),
            (Some(l), Some(n), None) => Some(format!("{l}, {n}")),
            (Some(l), None, None) => Some(l.to_owned()),
            _ => None,
        };
        records.push(OscRecord {
            cnpj,
            razao_social: razao.to_owned(),
            nome_fantasia: fantasia,
            ibge7: mun.ibge7.clone(),
            uf: mun.uf.clone(),
            address: end,
            bairro_raw: bairro,
            lat,
            lon,
            cnae: ger
                .get("cd_classe_atividade_economica_osc")
                .and_then(Value::as_str)
                .map(str::to_owned),
            natureza_juridica: cab
                .get("tx_nome_natureza_juridica_osc")
                .and_then(Value::as_str)
                .map(str::to_owned),
            dt_fundacao: ger
                .get("dt_fundacao_osc")
                .and_then(Value::as_str)
                .map(str::to_owned),
            policy_domain: String::from("assistencia_social"),
            areas: vec![String::from("sociedade_civil_ipea")],
            civic_priority: 3,
        });
    }

    let payload = json!({
        "ibge7": mun.ibge7,
        "total_geo": total_geo,
        "records": records,
    });
    let bytes = serde_json::to_vec_pretty(&payload).unwrap_or_default();
    let hash = sha256_hex(&bytes);
    let _ = std::fs::write(&cache_file, &bytes);
    Ok((total_geo, records, hash))
}

/// Sincroniza OSCs reais com CNPJ do Mapa das OSCs / IPEA (`public_facilities` `facility_type = 'osc'`
/// + pré-cadastro auditável `pending` em `community_orgs`), com cache streaming em `data/raw/oscs/`.
#[cfg(feature = "sqlite")]
pub async fn sync_oscs_ipea(
    db_path: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_oscs_ipea_db(&db, raw_cache_dir, uf_filter, online).await
}

pub async fn sync_oscs_ipea_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "oscs");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache OSCs: {e}")))?;

    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;

    let source_label = "IPEA — Mapa das Organizações da Sociedade Civil (OSCs)";

    // 1. Procura CSV oficial já em cache em data/raw/oscs/
    let mut cached_csv: Option<PathBuf> = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
        })
        .max_by_key(|p| {
            p.metadata().map(|m| m.len()).unwrap_or(0)
        });

    let mut used_url = String::from(MAPA_OSC_DEFAULT_CSV_URL);
    let mut payload_hash: Option<String> = None;

    if let Some(ref p) = cached_csv {
        payload_hash = Some(sha256_file(p)?);
    } else if online {
        // Descobre o link oficial mais recente de base CSV no portal do IPEA e baixa em streaming
        if let Ok(client) = build_http_client(120) {
            if let Ok(resp) = client.get(MAPA_OSC_BASE_PAGE_URL).send().await
                && resp.status().is_success()
                && let Ok(html) = resp.text().await
                && let Some(discovered) = discover_mapa_osc_csv_url(&html)
            {
                used_url = discovered;
            }
            let filename = used_url
                .rsplit('/')
                .next()
                .filter(|s| s.ends_with(".csv"))
                .unwrap_or("20260806_MOSC_baseDivulgacao.csv");
            let dest = cache_dir.join(filename);
            if let Ok((actual_url, hash)) =
                stream_download_to_cache(&client, &[used_url.as_str(), MAPA_OSC_DEFAULT_CSV_URL], &dest).await
            {
                used_url = actual_url;
                payload_hash = Some(hash);
                cached_csv = Some(dest);
            }
        }
    }

    let mut records_read = 0_usize;
    let mut total_active_by_mun: HashMap<String, usize> = HashMap::new();
    let mut selected_by_mun: HashMap<String, Vec<OscRecord>> = HashMap::new();
    let mut covered_muns: HashSet<String> = HashSet::new();
    let mut cache_path_out: Option<String> = None;

    if let Some(ref csv_path) = cached_csv {
        cache_path_out = Some(csv_path.display().to_string());
        let parsed = parse_mapa_osc_csv_streaming(csv_path, &targets)?;
        records_read = parsed.rows_read;
        total_active_by_mun = parsed.total_active_by_mun;
        selected_by_mun = parsed.selected_by_mun;
        for m in &targets.list {
            covered_muns.insert(m.id.clone());
        }
    } else if online {
        // Fallback automático: API REST oficial do Mapa das OSCs por município
        if let Ok(client) = build_http_client(20) {
            let mut api_hashes = Vec::new();
            used_url = format!("{MAPA_OSC_API_BASE}/geo/oscs/municipio/{{ibge7}}");
            for m in targets.list.iter().filter(|m| m.ibge7.len() == 7) {
                if let Ok((tot, recs, h)) = fetch_oscs_ipea_api_for_mun(&client, m, &cache_dir).await {
                    records_read += tot;
                    total_active_by_mun.insert(m.id.clone(), tot);
                    selected_by_mun.insert(m.id.clone(), recs);
                    covered_muns.insert(m.id.clone());
                    api_hashes.push(h);
                    cache_path_out = Some(cache_dir.display().to_string());
                }
            }
            if !api_hashes.is_empty() {
                payload_hash = Some(sha256_hex(api_hashes.join("|").as_bytes()));
            }
        }
    }

    let now = utc_now_iso();
    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_index = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;

    let (
        facilities_upserted,
        orgs_upserted,
        bairro_matches,
        muns_ingested,
        muns_measured_zero,
    ) = db.in_transaction(|tx| {
        let mut facilities_upserted = 0_usize;
        let mut orgs_upserted = 0_usize;
        let mut bairro_matches = 0_usize;

        for m in &targets.list {
            let Some(recs) = selected_by_mun.get(&m.id) else {
                continue;
            };
            let mut pre_reg_count = 0_usize;
            for osc in recs {
                let resolved_tid = bairro_index.resolve(&m.id, osc.bairro_raw.as_deref());
                if resolved_tid != m.id {
                    bairro_matches += 1;
                }
                let display_name = osc
                    .nome_fantasia
                    .as_deref()
                    .filter(|s| s.len() >= 3)
                    .unwrap_or(&osc.razao_social);
                let fid = format!("fac-osc-{}", osc.cnpj);
                let meta = json!({
                    "cnpj": osc.cnpj,
                    "razao_social": osc.razao_social,
                    "nome_fantasia": osc.nome_fantasia,
                    "natureza_juridica": osc.natureza_juridica,
                    "cnae": osc.cnae,
                    "dt_fundacao": osc.dt_fundacao,
                    "areas_atuacao": osc.areas,
                    "bairro_raw": osc.bairro_raw,
                    "source_url": used_url,
                })
                .to_string();

                tx.execute(
                    "INSERT INTO public_facilities (
                        id, territory_id, facility_type, managing_sphere, policy_domain_code,
                        managing_authority_id, name, address, lat, lon, source_name, external_id,
                        metadata_json, updated_at
                     ) VALUES (?1, ?2, 'osc', 'community_nonprofit', ?3, NULL, ?4, ?5, ?6, ?7,
                               'IPEA — Mapa das OSCs (Base Oficial)', ?8, ?9, ?10)
                     ON CONFLICT(id) DO UPDATE SET
                        territory_id = excluded.territory_id,
                        policy_domain_code = excluded.policy_domain_code,
                        name = excluded.name,
                        address = COALESCE(excluded.address, public_facilities.address),
                        lat = COALESCE(excluded.lat, public_facilities.lat),
                        lon = COALESCE(excluded.lon, public_facilities.lon),
                        source_name = excluded.source_name,
                        external_id = excluded.external_id,
                        metadata_json = excluded.metadata_json,
                        updated_at = excluded.updated_at",
                    &[
                        SqlParam::from(&fid),
                        SqlParam::from(&resolved_tid),
                        SqlParam::from(&osc.policy_domain),
                        SqlParam::from(display_name),
                        SqlParam::from(osc.address.as_deref()),
                        SqlParam::from(osc.lat),
                        SqlParam::from(osc.lon),
                        SqlParam::from(&osc.cnpj),
                        SqlParam::from(&meta),
                        SqlParam::from(&now),
                    ],
                )?;
                facilities_upserted += 1;

                // Pré-cadastro auditável (`pending`) para OSCs de defesa de direitos/assistência
                if pre_reg_count < MAX_PRE_REGISTERED_ORGS_PER_MUN
                    && osc.civic_priority >= 3
                {
                    let oid = format!("org-ipea-{}", osc.cnpj);
                    let org_type = classify_community_org_type(display_name);
                    let contact = json!({
                        "cnpj": osc.cnpj,
                        "razao_social": osc.razao_social,
                        "cnae": osc.cnae,
                        "areas_atuacao": osc.areas,
                        "source": "IPEA Mapa das OSCs (pré-cadastro auditável)",
                        "source_url": MAPA_OSC_BASE_PAGE_URL,
                    })
                    .to_string();
                    tx.execute(
                        "INSERT INTO community_orgs (
                            id, name, territory_id, org_type, verification_status,
                            contact_public_json, created_at
                         ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6)
                         ON CONFLICT(id) DO UPDATE SET
                            name = excluded.name,
                            territory_id = excluded.territory_id,
                            org_type = excluded.org_type,
                            contact_public_json = excluded.contact_public_json",
                        &[
                            SqlParam::from(&oid),
                            SqlParam::from(display_name),
                            SqlParam::from(&resolved_tid),
                            SqlParam::from(org_type),
                            SqlParam::from(&contact),
                            SqlParam::from(&now),
                        ],
                    )?;
                    pre_reg_count += 1;
                    orgs_upserted += 1;
                }
            }
        }

        let mut muns_ingested = 0_usize;
        let mut muns_measured_zero = 0_usize;

        for m in &targets.list {
            let total_active = total_active_by_mun.get(&m.id).copied().unwrap_or(0);
            let indexed = selected_by_mun.get(&m.id).map(Vec::len).unwrap_or(0);
            if total_active > 0 {
                muns_ingested += 1;
                let truncated = indexed < total_active;
                let prov_meta = ProvenanceMeta {
                    source_total_records: Some(total_active as i64),
                    is_truncated: truncated,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                let detail = if truncated {
                    format!(
                        "{total_active} OSCs ativas oficiais identificadas no Mapa das OSCs/IPEA (amostragem explícita: {indexed}/{total_active} indexadas prioritariamente; is_truncated=1)."
                    )
                } else {
                    format!(
                        "{total_active} OSCs ativas oficiais identificadas no Mapa das OSCs/IPEA ({indexed} indexadas integralmente em equipamentos/rede cívica)."
                    )
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "mapa_oscs_ipea",
                    source_label,
                    "ingested",
                    Some(2026),
                    indexed as i64,
                    Some(&used_url),
                    payload_hash.as_deref(),
                    &detail,
                    &now,
                    &prov_meta,
                )?;
            } else if covered_muns.contains(&m.id) {
                muns_measured_zero += 1;
                let prov_meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "mapa_oscs_ipea",
                    source_label,
                    "measured_zero",
                    Some(2026),
                    0,
                    Some(&used_url),
                    payload_hash.as_deref(),
                    "Base oficial do Mapa das OSCs/IPEA consultada (HTTP 200) com 0 OSCs ativas cadastradas neste município (zero medido).",
                    &now,
                    &prov_meta,
                )?;
            } else {
                upsert_data_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "mapa_oscs_ipea",
                    source_label,
                    "source_unavailable",
                    None,
                    0,
                    Some(MAPA_OSC_BASE_PAGE_URL),
                    None,
                    "Modo offline sem CSV/JSON em data/raw/oscs/ ou indisponibilidade temporária do portal IPEA Mapa das OSCs.",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }

        Ok((
            facilities_upserted,
            orgs_upserted,
            bairro_matches,
            muns_ingested,
            muns_measured_zero,
        ))
    })?;

    let muns_unavail = targets
        .list
        .len()
        .saturating_sub(muns_ingested + muns_measured_zero);
    let status = if muns_ingested > 0 {
        "ingested"
    } else if muns_measured_zero > 0 {
        "measured_zero"
    } else {
        "source_unavailable"
    };

    let detail = if status == "source_unavailable" {
        format!(
            "Nenhum arquivo oficial do Mapa das OSCs encontrado em {} e API/download indisponíveis.",
            cache_dir.display()
        )
    } else {
        format!(
            "{facilities_upserted} OSCs reais indexadas ({orgs_upserted} pré-cadastradas como pending em community_orgs, {bairro_matches} vinculadas a bairros oficiais IBGE) em {muns_ingested} municípios."
        )
    };

    Ok(AxisBSyncReport {
        source_code: String::from("mapa_oscs_ipea"),
        source_label: String::from(source_label),
        status: String::from(status),
        source_url: used_url,
        cache_path: cache_path_out,
        payload_sha256: payload_hash,
        reference_year: if status == "source_unavailable" {
            None
        } else {
            Some(2026)
        },
        uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
        records_read,
        facilities_upserted,
        authorities_upserted: 0,
        community_orgs_upserted: orgs_upserted,
        bairro_matches,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_measured_zero,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: muns_unavail,
        detail,
    })
}

/// Classifies participatory sectoral municipal councils (`conselho_setorial_paritario`) distinct
/// from ordinary CSOs (`osc_mapa_ipea`), excluding executive `Conselho Tutelar` (`authority_units`).
#[must_use]
pub fn classify_community_org_type(name: &str) -> &'static str {
    let norm = normalize_pt_ascii(name);
    if norm.contains("conselho tutelar") {
        return "osc_mapa_ipea";
    }
    const COUNCIL_PATTERNS: &[&str] = &[
        "conselho municipal de saude",
        "conselho de saude",
        "conselho municipal de educacao",
        "conselho de educacao",
        "cacs-fundeb",
        "cacs fundeb",
        "conselho do fundeb",
        "conselho municipal de assistencia social",
        "conselho de assistencia social",
        "cmas",
        "cmdca",
        "conselho municipal dos direitos da crianca",
        "conselho alimentar escolar",
        "cae ",
    ];
    if COUNCIL_PATTERNS.iter().any(|pat| norm.contains(pat)) {
        "conselho_setorial_paritario"
    } else {
        "osc_mapa_ipea"
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use rusqlite::OptionalExtension;

    use super::*;
    use capiba_store::db::open_connection;
    use crate::connectors::test_helpers::setup_axis_b_test_db;

    #[tokio::test]
    async fn sync_oscs_ipea_parses_real_mosc_csv_and_preregisters_pending_orgs() {
        let (base, db) = setup_axis_b_test_db("oscs");
        let raw_dir = base.join("raw");
        let osc_dir = raw_dir.join("oscs");
        std::fs::create_dir_all(&osc_dir).expect("mkdir oscs");

        let sample_csv = concat!(
            "cnpj;tx_razao_social_osc;tx_nome_fantasia_osc;natureza_juridica;matriz_filial;situacao_cadastral;dt_fundacao_osc;removida_do_mosc;data_fechamento;ano_fechamento;tx_endereco_completo;cd_municipio;municipio_nome;UF_Sigla;longitude;latitude;cnae;cnae_secundaria;Area_Assistencia_social;Area_Cultura_e_recreacao;Area_Desenvolvimento_e_defesa_de_direitos_e_interesses;Area_Educacao_e_pesquisa;Area_Religiao;Area_Saude\n",
            "09252272000153;ASSOCIACAO DEFESA DIREITOS RECIFE;INSTITUTO BOA VISTA REAL;3999;Matriz;Ativa;2007-08-10;não;;;RUA DA AURORA 53, BOA VISTA, Recife, PE, 50050000;2611606;RECIFE;PE;-34,879367;-8,06329;94995;;1;0;1;0;0;0\n",
            "01022772000197;OSC BAIXADA IGNORADA;BAIXADA;3999;Matriz;Nula ou Baixada;1996-01-23;sim;;;CENTRO, Recife, PE;2611606;RECIFE;PE;-34,88;-8,06;94308;;0;0;1;0;0;0\n"
        );
        std::fs::write(
            osc_dir.join("20260806_MOSC_baseDivulgacao.csv"),
            sample_csv,
        )
        .expect("write csv");

        let rep = sync_oscs_ipea(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync oscs");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.records_read, 2);
        assert_eq!(rep.facilities_upserted, 1);
        assert_eq!(rep.community_orgs_upserted, 1);
        assert_eq!(rep.bairro_matches, 1);

        let conn = open_connection(&db).expect("open");
        let (tid, lat): (String, Option<f64>) = conn
            .query_row(
                "SELECT territory_id, lat FROM public_facilities WHERE id = 'fac-osc-09252272000153'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("osc fac");
        assert_eq!(tid, "br-pe-recife-boa-vista");
        assert!((lat.unwrap_or(0.0) - (-8.06329)).abs() < 1e-4);

        let org_status: String = conn
            .query_row(
                "SELECT verification_status FROM community_orgs WHERE id = 'org-ipea-09252272000153'",
                [],
                |r| r.get(0),
            )
            .expect("org");
        assert_eq!(org_status, "pending");

        // Campina/SP no mesmo CSV (sem OSCs para Campinas) deve registrar measured_zero, jamais entity_omission_verified
        let campinas_status: Option<String> = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-campinas' AND source_code = 'mapa_oscs_ipea'",
                [],
                |r| r.get(0),
            )
            .optional()
            .expect("campinas prov query");
        assert!(campinas_status.is_none());

        let rep_sp = sync_oscs_ipea(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sync oscs sp");
        assert_eq!(rep_sp.status, "measured_zero");
        assert_eq!(rep_sp.municipalities_measured_zero, 1);
        assert_eq!(rep_sp.municipalities_omission_verified, 0);
        let sp_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-campinas' AND source_code = 'mapa_oscs_ipea'",
                [],
                |r| r.get(0),
            )
            .expect("campinas prov");
        assert_eq!(sp_status, "measured_zero");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn osc_priority_omits_lat_lon_bonus_and_cap_is_row_order_independent() {
        let (base, db_path) = setup_axis_b_test_db("oscs_det");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let targets = resolve_target_municipalities_db(&db, Some("PE")).expect("targets");

        let header = "cnpj;tx_razao_social_osc;situacao_cadastral;removida_do_mosc;cd_municipio;longitude;latitude;Area_Assistencia_social;Area_Desenvolvimento_e_defesa_de_direitos_e_interesses\n";
        let mut rows = Vec::new();
        // 250 OSCs: geocoded and non-geocoded have identical civic_priority (no +1 lat/lon bonus)
        for i in 1..=250_u64 {
            let cnpj = format!("{:014}", 10_000_000_000_000_u64 + (251 - i));
            let (lon, lat) = if i % 2 == 0 {
                ("-34,88", "-8,06")
            } else {
                ("", "")
            };
            rows.push(format!(
                "{cnpj};OSC {i};Ativa;não;2611606;{lon};{lat};1;0\n"
            ));
        }

        let csv_fwd_path = base.join("oscs_fwd.csv");
        let csv_rev_path = base.join("oscs_rev.csv");
        std::fs::write(&csv_fwd_path, format!("{header}{}", rows.join(""))).expect("write fwd");
        rows.reverse();
        std::fs::write(&csv_rev_path, format!("{header}{}", rows.join(""))).expect("write rev");

        let parsed_fwd = parse_mapa_osc_csv_streaming(&csv_fwd_path, &targets).expect("parse fwd");
        let parsed_rev = parse_mapa_osc_csv_streaming(&csv_rev_path, &targets).expect("parse rev");

        let sel_fwd = parsed_fwd.selected_by_mun.get("br-pe-recife").unwrap();
        let sel_rev = parsed_rev.selected_by_mun.get("br-pe-recife").unwrap();
        assert_eq!(sel_fwd.len(), MAX_OSCS_PER_MUNICIPALITY);
        assert_eq!(sel_rev.len(), MAX_OSCS_PER_MUNICIPALITY);

        let cnpjs_fwd: Vec<&str> = sel_fwd.iter().map(|r| r.cnpj.as_str()).collect();
        let cnpjs_rev: Vec<&str> = sel_rev.iter().map(|r| r.cnpj.as_str()).collect();
        assert_eq!(cnpjs_fwd, cnpjs_rev);

        // Highest priority / smallest CNPJ comes first regardless of lat/lon
        assert!(sel_fwd.iter().all(|r| r.civic_priority == 3));
        assert_eq!(sel_fwd[0].cnpj, "10000000000001");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn classify_community_org_type_identifies_sectoral_councils() {
        assert_eq!(
            classify_community_org_type("Conselho Municipal de Saúde do Recife"),
            "conselho_setorial_paritario"
        );
        assert_eq!(
            classify_community_org_type("CMDCA - Conselho Municipal dos Direitos da Criança"),
            "conselho_setorial_paritario"
        );
        assert_eq!(
            classify_community_org_type("Conselho do CACS-FUNDEB Municipal"),
            "conselho_setorial_paritario"
        );
        // Conselho Tutelar is an authority_unit, not classified as sectoral participatory council here
        assert_eq!(
            classify_community_org_type("Conselho Tutelar RPA 6"),
            "osc_mapa_ipea"
        );
        assert_eq!(
            classify_community_org_type("Associação de Moradores do Ibura"),
            "osc_mapa_ipea"
        );
    }
}
