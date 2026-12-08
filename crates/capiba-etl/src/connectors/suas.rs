//! Conector Oficial SAGI / MDS — CadSUAS / Censo SUAS (Eixo B: CRAS, CREAS, Centro POP).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::ProvenanceMeta;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::neighborhood_match::{
    BairroIndex, find_managing_authority_for_domain_db, resolve_target_municipalities_db, slugify,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, normalize_header_key, parse_brazil_coords,
    parse_delimited_line, strip_html_tags,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir};
use crate::common::provenance::{
    AxisBSyncReport, OfficialFetchOutcome, record_outcome_provenance_with_meta_db,
};

pub const CADSUAS_FORM_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/visualizarConsultaExterna.html";
pub const CADSUAS_SEARCH_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/pesquisarConsultaExterna.html";
pub const CADSUAS_DETAIL_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/visualizarEntidadeConsultaExterna.html";

/// Limite de consultas detalhadas de endereço CadSUAS (`aba=endereco_contatos`) por UF em
/// municípios ativos para manter o tempo de sincronização rápido e respeitoso ao servidor MDS.
const MAX_CADSUAS_DETAIL_ENRICH_PER_UF: usize = 80;
/// Teto defensivo de páginas DisplayTag por tipo de equipamento em uma UF.
const MAX_CADSUAS_PAGES_PER_KIND: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CachedCadsuasUfResult {
    units: Vec<SuasUnitRecord>,
    #[serde(default)]
    is_truncated: bool,
    #[serde(default)]
    truncation_reasons: Vec<String>,
}

fn decode_cached_cadsuas_uf(raw: &[u8]) -> Option<CachedCadsuasUfResult> {
    if raw.is_empty() {
        return None;
    }
    if let Ok(res) = serde_json::from_slice::<CachedCadsuasUfResult>(raw) {
        return Some(res);
    }
    serde_json::from_slice::<Vec<SuasUnitRecord>>(raw)
        .ok()
        .map(|units| CachedCadsuasUfResult {
            units,
            is_truncated: false,
            truncation_reasons: Vec::new(),
        })
}

// =========================================================================
// 1. SAGI / MDS — CadSUAS / Censo SUAS (CRAS, CREAS, Centro POP)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SuasUnitRecord {
    identificador: String,
    cadsuas_codigo: Option<String>,
    name: String,
    suas_kind: String, // "CRAS" | "CREAS" | "CREAS_REGIONAL" | "CENTRO_POP"
    uf: String,
    municipio: String,
    ibge_code: Option<String>,
    address: Option<String>,
    bairro: Option<String>,
    cep: Option<String>,
    phone: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
}

impl SuasUnitRecord {
    fn facility_type(&self) -> &'static str {
        let k = normalize_pt_ascii(&self.suas_kind);
        if k.contains("creas") {
            "creas"
        } else if k.contains("cras") {
            "cras"
        } else {
            "other"
        }
    }

    fn managing_sphere(&self) -> &'static str {
        let k = normalize_pt_ascii(&self.suas_kind);
        if k.contains("regional") || k.contains("estadual") {
            "state"
        } else {
            "municipal"
        }
    }
}

fn infer_bairro_from_suas_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    for prefix in [
        "CRAS ",
        "CREAS ",
        "CENTRO POP ",
        "Centro Pop ",
        "Centro POP ",
        "Cras ",
        "Creas ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let candidate = rest
                .trim_start_matches(['-', '–', ':', ' '])
                .trim();
            if candidate.len() >= 3 {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn parse_cadsuas_total_pages(html: &str) -> usize {
    let mut max_page = 1_usize;
    let needle = "d-5461696-p=";
    let mut rest = html;
    while let Some(pos) = rest.find(needle) {
        let after = &rest[pos + needle.len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(p) = digits.parse::<usize>()
            && p > max_page
        {
            max_page = p;
        }
        rest = after;
    }
    max_page
}

fn parse_cadsuas_list_html(html: &str, suas_kind: &str) -> Vec<SuasUnitRecord> {
    let mut out = Vec::new();
    let Some(tbl_start) = html.find("id=\"entidadeList\"") else {
        return out;
    };
    let after_tbl = &html[tbl_start..];
    let tbl_slice = match after_tbl.find("</table>") {
        Some(end) => &after_tbl[..end],
        None => after_tbl,
    };
    let Some(tbody_pos) = tbl_slice.find("<tbody>") else {
        return out;
    };
    let tbody = &tbl_slice[tbody_pos + 7..];

    let mut pos = 0;
    while let Some(tr_rel) = tbody[pos..].find("<tr") {
        let tr_start = pos + tr_rel;
        let Some(tr_end_rel) = tbody[tr_start..].find("</tr>") else {
            break;
        };
        let row_html = &tbody[tr_start..tr_start + tr_end_rel];
        pos = tr_start + tr_end_rel + 5;

        // Extrai todas as células <td>...</td>
        let mut cells: Vec<&str> = Vec::new();
        let mut cpos = 0;
        while let Some(td_rel) = row_html[cpos..].find("<td") {
            let td_open = cpos + td_rel;
            let Some(gt) = row_html[td_open..].find('>') else {
                break;
            };
            let content_start = td_open + gt + 1;
            let Some(td_close_rel) = row_html[content_start..].find("</td>") else {
                break;
            };
            cells.push(&row_html[content_start..content_start + td_close_rel]);
            cpos = content_start + td_close_rel + 5;
        }
        if cells.len() < 5 {
            continue;
        }
        let name_cell = cells[1];
        let codigo = name_cell.find("codigo=").map(|i| {
            name_cell[i + 7..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        });
        let name = strip_html_tags(name_cell);
        let identificador = strip_html_tags(cells[2]);
        let uf = strip_html_tags(cells[3]).to_uppercase();
        let municipio = strip_html_tags(cells[4]);
        if name.is_empty() || identificador.is_empty() {
            continue;
        }
        let id_digits: String = identificador.chars().filter(|c| c.is_ascii_digit()).collect();
        let ibge_code = if id_digits.len() >= 6 {
            Some(id_digits[..6].to_owned())
        } else {
            None
        };
        out.push(SuasUnitRecord {
            identificador: id_digits,
            cadsuas_codigo: codigo.filter(|s| !s.is_empty()),
            name,
            suas_kind: suas_kind.to_owned(),
            uf,
            municipio,
            ibge_code,
            address: None,
            bairro: None,
            cep: None,
            phone: None,
            lat: None,
            lon: None,
        });
    }
    out
}

fn parse_cadsuas_address_html(html: &str) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let text = strip_html_tags(html);
    let addr_block = text.find("Endereço:").map(|idx| {
        let after = &text[idx + "Endereço:".len()..];
        let end = after
            .find("Telefone:")
            .or_else(|| after.find("E-mail"))
            .or_else(|| after.find("ACESSAR AREA RESTRITA"))
            .unwrap_or(after.len());
        after[..end].trim().to_owned()
    });

    let mut bairro: Option<String> = None;
    let mut cep: Option<String> = None;
    if let Some(ref ab) = addr_block
        && let Some(cidx) = ab.find("CEP:")
    {
        let after_cep = ab[cidx + 4..].trim();
        let raw_cep: String = after_cep
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
            .collect();
        let digits: String = raw_cep.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 8 {
            cep = Some(format!("{}-{}", &digits[..5], &digits[5..]));
        }
        // Formato típico CadSUAS: "RUA Mário Libório, 0, Campina do Barreto, CEP: 52.121-000, RECIFE/PE"
        let before_cep = ab[..cidx].trim().trim_end_matches(',');
        let parts: Vec<&str> = before_cep
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() >= 2
            && let Some(&last) = parts.last()
            && !last.chars().all(|c| c.is_ascii_digit())
        {
            bairro = Some(last.to_owned());
        }
    }

    let phone = text.find("Telefone:").and_then(|idx| {
        let after = &text[idx + "Telefone:".len()..];
        let end = after
            .find("E-mail")
            .or_else(|| after.find("Site:"))
            .unwrap_or(after.len().min(40));
        let p = after[..end].trim();
        if p.is_empty() || p == "-" || p.to_lowercase().contains("oculto") {
            None
        } else {
            Some(p.to_owned())
        }
    });

    (addr_block.filter(|s| !s.is_empty() && s != "-"), bairro, cep, phone)
}

fn parse_suas_csv_file(path: &Path) -> StoreResult<Vec<SuasUnitRecord>> {
    let raw = std::fs::read(path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler CSV SUAS {}: {e}", path.display())))?;
    let text = decode_latin1_or_utf8(&raw);
    let mut lines = text.lines();
    let header_line = lines.next().unwrap_or("");
    let delim = detect_csv_delimiter(header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        names.iter().find_map(|&n| headers.get(n).copied())
    };

    let i_id = find_col(&[
        "nu_identificador",
        "identificador",
        "id_cras",
        "id_creas",
        "id_centro_pop",
        "co_unidade",
        "id",
    ]);
    let i_name = find_col(&[
        "no_unidade",
        "nome",
        "nome_unidade",
        "identificacao",
        "q0_1",
        "denominacao",
    ]);
    let i_kind = find_col(&["tipo_equipamento", "tipo", "tipo_unidade", "equipamento"]);
    let i_ibge = find_col(&["ibge7", "ibge", "co_municipio", "cod_ibge", "codigo_ibge"]);
    let i_uf = find_col(&["uf", "sg_uf", "estado"]);
    let i_mun = find_col(&["municipio", "no_municipio", "nome_municipio"]);
    let i_end = find_col(&["endereco", "ds_endereco", "logradouro"]);
    let i_bai = find_col(&["bairro", "no_bairro"]);
    let i_cep = find_col(&["cep", "co_cep"]);
    let i_tel = find_col(&["telefone", "fone"]);
    let i_lat = find_col(&["latitude", "lat"]);
    let i_lon = find_col(&["longitude", "lon", "lng"]);

    let default_kind = {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_uppercase();
        if fname.contains("CREAS") {
            "CREAS"
        } else if fname.contains("POP") {
            "CENTRO_POP"
        } else {
            "CRAS"
        }
    };

    let mut out = Vec::new();
    for (row_idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx: Option<usize>| -> Option<String> {
            idx.and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let Some(name) = get(i_name) else {
            continue;
        };
        let ibge_code = get(i_ibge).map(|s| s.chars().filter(|c| c.is_ascii_digit()).collect::<String>());
        let identificador = get(i_id)
            .map(|s| s.chars().filter(|c| c.is_ascii_digit()).collect::<String>())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "{}-{}",
                    ibge_code.as_deref().unwrap_or("000000"),
                    row_idx + 1
                )
            });
        let kind = get(i_kind).unwrap_or_else(|| {
            let n = normalize_pt_ascii(&name);
            if n.contains("creas") {
                String::from("CREAS")
            } else if n.contains("centro pop") || n.contains("centropop") {
                String::from("CENTRO_POP")
            } else if n.contains("cras") {
                String::from("CRAS")
            } else {
                // Onda 7A §1.3: nunca coagir unidade sem tipo conhecido (ex.: Casa-Lar / Abrigo) para "CRAS".
                let _ = default_kind;
                String::from("PENDING_CLASSIFICATION")
            }
        });
        let (lat, lon) = parse_brazil_coords(
            get(i_lat).as_deref(),
            get(i_lon).as_deref(),
        );
        out.push(SuasUnitRecord {
            identificador,
            cadsuas_codigo: None,
            name,
            suas_kind: kind,
            uf: get(i_uf).unwrap_or_default().to_uppercase(),
            municipio: get(i_mun).unwrap_or_default(),
            ibge_code: ibge_code.filter(|s| s.len() >= 6),
            address: get(i_end),
            bairro: get(i_bai),
            cep: get(i_cep),
            phone: get(i_tel),
            lat,
            lon,
        });
    }
    Ok(out)
}

async fn fetch_cadsuas_uf_live(
    client: &reqwest::Client,
    uf: &str,
    active_ibge6: &HashSet<String>,
) -> Result<CachedCadsuasUfResult, String> {
    fetch_cadsuas_uf_live_with_endpoints(
        client,
        uf,
        active_ibge6,
        CADSUAS_FORM_URL,
        CADSUAS_SEARCH_URL,
        CADSUAS_DETAIL_URL,
        MAX_CADSUAS_PAGES_PER_KIND,
    )
    .await
}

async fn fetch_cadsuas_uf_live_with_endpoints(
    client: &reqwest::Client,
    uf: &str,
    active_ibge6: &HashSet<String>,
    form_url: &str,
    search_url: &str,
    detail_url: &str,
    max_pages_cap: usize,
) -> Result<CachedCadsuasUfResult, String> {
    // 1. Inicializa sessão CadSUAS e captura JSESSIONID
    let init_resp = client
        .get(form_url)
        .send()
        .await
        .map_err(|e| format!("Falha ao abrir sessão CadSUAS: {e}"))?;
    if !init_resp.status().is_success() {
        return Err(format!("CadSUAS respondeu HTTP {}", init_resp.status()));
    }
    let cookie = init_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let mut units: Vec<SuasUnitRecord> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut is_truncated = false;
    let mut truncation_reasons: Vec<String> = Vec::new();
    let mut any_tipo_page1_ok = false;
    let mut first_page1_err: Option<String> = None;
    let mut failed_page1_reasons: Vec<String> = Vec::new();

    for &(tipo_code, kind_label) in &[
        ("05", "CRAS"),
        ("26", "CREAS"),
        ("31", "CREAS_REGIONAL"),
        ("32", "CENTRO_POP"),
    ] {
        let mut page = 1_usize;
        let mut max_pages = 1_usize;
        let mut hit_fetch_error = false;
        while page <= max_pages && page <= max_pages_cap {
            let url = format!(
                "{search_url}?consultaExternaHelper.tipoBusca=ent&consultaExternaHelper.endereco.municipio.uf.sigla={uf}&consultaExternaHelper.endereco.municipio.id=&consultaExternaHelper.tipoEntidade.id={tipo_code}&d-5461696-p={page}"
            );
            let mut req = client.get(&url);
            if !cookie.is_empty() {
                req = req.header(reqwest::header::COOKIE, &cookie);
            }
            let resp = match req.send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    let msg = format!("CadSUAS UF={uf} tipo={tipo_code} p={page} HTTP {}", r.status());
                    if page > 1 {
                        is_truncated = true;
                        truncation_reasons.push(format!(
                            "mid_pagination_error(tipo={tipo_code},page={page},status={})",
                            r.status()
                        ));
                    } else {
                        if first_page1_err.is_none() {
                            first_page1_err = Some(msg.clone());
                        }
                        failed_page1_reasons.push(format!(
                            "page1_http_error(tipo={tipo_code},status={})",
                            r.status()
                        ));
                    }
                    hit_fetch_error = true;
                    break;
                }
                Err(e) => {
                    let msg = format!("CadSUAS UF={uf} tipo={tipo_code} p={page} erro: {e}");
                    if page > 1 {
                        is_truncated = true;
                        truncation_reasons.push(format!(
                            "mid_pagination_error(tipo={tipo_code},page={page})"
                        ));
                    } else {
                        if first_page1_err.is_none() {
                            first_page1_err = Some(msg);
                        }
                        failed_page1_reasons.push(format!("page1_fetch_error(tipo={tipo_code})"));
                    }
                    hit_fetch_error = true;
                    break;
                }
            };
            let html = match resp.text().await {
                Ok(text) => text,
                Err(e) => {
                    let msg = format!("Erro leitura HTML CadSUAS: {e}");
                    if page > 1 {
                        is_truncated = true;
                        truncation_reasons.push(format!(
                            "mid_pagination_html_error(tipo={tipo_code},page={page})"
                        ));
                    } else {
                        if first_page1_err.is_none() {
                            first_page1_err = Some(msg);
                        }
                        failed_page1_reasons.push(format!("page1_html_error(tipo={tipo_code})"));
                    }
                    hit_fetch_error = true;
                    break;
                }
            };
            if page == 1 {
                any_tipo_page1_ok = true;
            }
            max_pages = max_pages.max(parse_cadsuas_total_pages(&html));
            let page_rows = parse_cadsuas_list_html(&html, kind_label);
            if page_rows.is_empty() {
                break;
            }
            for u in page_rows {
                if seen_ids.insert(u.identificador.clone()) {
                    units.push(u);
                }
            }
            page += 1;
        }
        if !hit_fetch_error && page > max_pages_cap && max_pages > max_pages_cap {
            is_truncated = true;
            truncation_reasons.push(format!(
                "pagination_cap_{max_pages_cap}(tipo={tipo_code},max_pages={max_pages})"
            ));
        }
    }

    if !any_tipo_page1_ok {
        return Err(first_page1_err.unwrap_or_else(|| format!("CadSUAS UF={uf} sem resposta válida")));
    }
    if !failed_page1_reasons.is_empty() {
        is_truncated = true;
        truncation_reasons.extend(failed_page1_reasons);
    }

    // 2. Enriquece endereço/bairro/CEP/telefone para equipamentos de municípios ativos (lotes de 4)
    let all_enrich_indices: Vec<usize> = units
        .iter()
        .enumerate()
        .filter(|(_, u)| {
            u.cadsuas_codigo.is_some()
                && u.ibge_code
                    .as_deref()
                    .is_some_and(|c| active_ibge6.contains(c))
        })
        .map(|(i, _)| i)
        .collect();
    if all_enrich_indices.len() > MAX_CADSUAS_DETAIL_ENRICH_PER_UF {
        is_truncated = true;
        truncation_reasons.push(format!(
            "detail_enrich_cap_{MAX_CADSUAS_DETAIL_ENRICH_PER_UF}(eligible={})",
            all_enrich_indices.len()
        ));
    }
    let enrich_indices =
        &all_enrich_indices[..all_enrich_indices.len().min(MAX_CADSUAS_DETAIL_ENRICH_PER_UF)];

    for chunk in enrich_indices.chunks(4) {
        let fetch_one = |idx: Option<usize>| {
            let c = client.clone();
            let ck = cookie.clone();
            let codigo = idx.and_then(|i| units[i].cadsuas_codigo.clone());
            let base = detail_url.to_owned();
            async move {
                let code = codigo?;
                let url = format!("{base}?aba=endereco_contatos&codigo={code}");
                let mut req = c.get(&url);
                if !ck.is_empty() {
                    req = req.header(reqwest::header::COOKIE, &ck);
                }
                let resp = req.send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let html = resp.text().await.ok()?;
                Some(parse_cadsuas_address_html(&html))
            }
        };
        let (r0, r1, r2, r3) = tokio::join!(
            fetch_one(chunk.first().copied()),
            fetch_one(chunk.get(1).copied()),
            fetch_one(chunk.get(2).copied()),
            fetch_one(chunk.get(3).copied()),
        );
        for (slot, res) in chunk.iter().copied().zip([r0, r1, r2, r3]) {
            if let Some((addr, bairro, cep, phone)) = res {
                units[slot].address = addr;
                units[slot].bairro = bairro;
                units[slot].cep = cep;
                units[slot].phone = phone;
            }
        }
    }

    Ok(CachedCadsuasUfResult {
        units,
        is_truncated,
        truncation_reasons,
    })
}

/// Sincroniza equipamentos públicos reais do SUAS (CRAS, CREAS, CREAS Regional e Centro POP)
/// via MDS CadSUAS oficial (`http://aplicacoes.mds.gov.br/cadsuas/`) ou dump CSV Censo SUAS em
/// `data/raw/suas/`.
#[cfg(feature = "sqlite")]
pub async fn sync_suas_mds(
    db_path: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_suas_mds_db(&db, raw_cache_dir, uf_filter, online).await
}

pub async fn sync_suas_mds_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "suas");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache SUAS: {e}")))?;

    db.init_schema()?;
    let (targets, active_ibge6) = {
        let t = resolve_target_municipalities_db(db, uf_filter)?;
        let active6: HashSet<String> = t
            .list
            .iter()
            .filter(|m| m.is_active && m.ibge6.len() == 6)
            .map(|m| m.ibge6.clone())
            .collect();
        (t, active6)
    };

    let source_label = "MDS/SAGI — CadSUAS / Censo SUAS (CRAS, CREAS e Centros Pop)";
    let mut all_units: Vec<SuasUnitRecord> = Vec::new();
    let mut payload_hashes: Vec<String> = Vec::new();
    let mut ufs_ok: HashSet<String> = HashSet::new();
    let mut uf_truncations: HashMap<String, Vec<String>> = HashMap::new();
    let mut ufs_failed: Vec<String> = Vec::new();
    let mut used_cache_path: Option<String> = None;

    // 1. Verifica se existe CSV oficial local em data/raw/suas/
    let local_csvs: Vec<PathBuf> = std::fs::read_dir(&cache_dir)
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
        .collect();

    if !local_csvs.is_empty() {
        for csv_path in &local_csvs {
            payload_hashes.push(sha256_file(csv_path)?);
            let parsed = parse_suas_csv_file(csv_path)?;
            for u in parsed {
                if let Some(uf_f) = uf_filter
                    && !u.uf.is_empty()
                    && !u.uf.eq_ignore_ascii_case(uf_f.trim())
                {
                    continue;
                }
                if u.uf.len() == 2 {
                    ufs_ok.insert(u.uf.clone());
                }
                all_units.push(u);
            }
            used_cache_path = Some(csv_path.display().to_string());
        }
        // Em dump CSV local, considera UFs alvo cobertas pelo arquivo
        for uf in targets.distinct_ufs() {
            ufs_ok.insert(uf);
        }
    } else {
        // 2. Cache JSON por UF ou consulta oficial ao vivo no CadSUAS/MDS
        let target_ufs = targets.distinct_ufs();
        let client_opt = if online {
            build_http_client(20).ok()
        } else {
            None
        };
        for uf in &target_ufs {
            let uf_file = cache_dir.join(format!("cadsuas_{}.json", uf.to_lowercase()));
            if uf_file.exists()
                && let Ok(raw) = std::fs::read(&uf_file)
                && let Some(cached) = decode_cached_cadsuas_uf(&raw)
            {
                payload_hashes.push(sha256_hex(&raw));
                if cached.is_truncated {
                    uf_truncations.insert(uf.clone(), cached.truncation_reasons);
                }
                all_units.extend(cached.units);
                ufs_ok.insert(uf.clone());
                used_cache_path = Some(uf_file.display().to_string());
                continue;
            }
            if let Some(ref client) = client_opt {
                match fetch_cadsuas_uf_live(client, uf, &active_ibge6).await {
                    Ok(fetched) => {
                        let json_bytes = serde_json::to_vec_pretty(&fetched).map_err(|e| {
                            StoreError::BadRequest(format!("Erro JSON cache CadSUAS: {e}"))
                        })?;
                        let tmp_file = uf_file.with_extension("json.part");
                        std::fs::write(&tmp_file, &json_bytes).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao gravar cache CadSUAS: {e}"))
                        })?;
                        std::fs::rename(&tmp_file, &uf_file).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao renomear cache CadSUAS: {e}"))
                        })?;
                        payload_hashes.push(sha256_hex(&json_bytes));
                        if fetched.is_truncated {
                            uf_truncations.insert(uf.clone(), fetched.truncation_reasons);
                        }
                        all_units.extend(fetched.units);
                        ufs_ok.insert(uf.clone());
                        used_cache_path = Some(uf_file.display().to_string());
                    }
                    Err(_) => {
                        ufs_failed.push(uf.clone());
                    }
                }
            } else {
                ufs_failed.push(uf.clone());
            }
        }
    }

    let combined_hash = if payload_hashes.is_empty() {
        None
    } else if payload_hashes.len() == 1 {
        Some(payload_hashes[0].clone())
    } else {
        Some(sha256_hex(payload_hashes.join("|").as_bytes()))
    };

    let now = utc_now_iso();
    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_index = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;

    let mut auth_by_mun: HashMap<String, Option<String>> = HashMap::new();
    for m in &targets.list {
        let aid = find_managing_authority_for_domain_db(db, &m.id, "assistencia_social");
        auth_by_mun.insert(m.id.clone(), aid);
    }

    let (
        facilities_upserted,
        bairro_matches,
        muns_ingested,
        muns_measured_zero,
        muns_unavail,
    ) = db.in_transaction(|tx| {
        let mut facilities_upserted = 0_usize;
        let mut bairro_matches = 0_usize;
        let mut count_by_mun: HashMap<String, usize> = HashMap::new();

        for u in &all_units {
            let mun = u
                .ibge_code
                .as_deref()
                .and_then(|code| targets.get_by_ibge(code))
                .or_else(|| targets.get_by_uf_name(&u.uf, &u.municipio));
            let Some(mun) = mun else {
                continue;
            };
            let inferred_bairro = u
                .bairro
                .clone()
                .or_else(|| infer_bairro_from_suas_name(&u.name));
            let resolved_tid = bairro_index.resolve(&mun.id, inferred_bairro.as_deref());
            if resolved_tid != mun.id {
                bairro_matches += 1;
            }
            let fid = format!("fac-suas-{}", slugify(&u.identificador));
            let managing_auth = auth_by_mun.get(&mun.id).and_then(|o| o.as_deref());
            let addr = u.address.clone().unwrap_or_else(|| {
                if let Some(ref b) = u.bairro {
                    format!("{b} — {}/{}", mun.name, mun.uf)
                } else {
                    format!("{}/{} (CadSUAS MDS)", mun.name, mun.uf)
                }
            });
            let meta = json!({
                "cadsuas_identificador": u.identificador,
                "cadsuas_codigo": u.cadsuas_codigo,
                "tipo_suas": u.suas_kind,
                "bairro_raw": u.bairro,
                "cep": u.cep,
                "telefone": u.phone,
                "source_url": CADSUAS_FORM_URL,
            })
            .to_string();
            tx.execute(
                "INSERT INTO public_facilities (
                    id, territory_id, facility_type, managing_sphere, policy_domain_code,
                    managing_authority_id, name, address, lat, lon, source_name, external_id,
                    metadata_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 'assistencia_social', ?5, ?6, ?7, ?8, ?9,
                           'MDS/SAGI — CadSUAS / Censo SUAS (Oficial)', ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                    territory_id = excluded.territory_id,
                    facility_type = excluded.facility_type,
                    managing_sphere = excluded.managing_sphere,
                    managing_authority_id = COALESCE(excluded.managing_authority_id, public_facilities.managing_authority_id),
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
                    SqlParam::from(u.facility_type()),
                    SqlParam::from(u.managing_sphere()),
                    SqlParam::from(managing_auth),
                    SqlParam::from(&u.name),
                    SqlParam::from(&addr),
                    SqlParam::from(u.lat),
                    SqlParam::from(u.lon),
                    SqlParam::from(&u.identificador),
                    SqlParam::from(&meta),
                    SqlParam::from(&now),
                ],
            )?;
            facilities_upserted += 1;
            *count_by_mun.entry(mun.id.clone()).or_insert(0) += 1;
        }

        let mut muns_ingested = 0_usize;
        let mut muns_measured_zero = 0_usize;
        let mut muns_unavail = 0_usize;

        for m in &targets.list {
            let cnt = count_by_mun.get(&m.id).copied().unwrap_or(0);
            let trunc_reasons = uf_truncations.get(&m.uf);
            let is_uf_truncated = trunc_reasons.is_some();
            let uf_complete = ufs_ok.contains(&m.uf) && !is_uf_truncated;
            let meta = ProvenanceMeta {
                source_total_records: (cnt > 0 || uf_complete).then_some(cnt as i64),
                is_truncated: is_uf_truncated,
                reference_period: (cnt > 0 || uf_complete).then_some("2026"),
                is_provisional: false,
                budget_basis: None,
            };
            if cnt > 0 {
                muns_ingested += 1;
                let detail = if let Some(reasons) = trunc_reasons {
                    format!(
                        "{cnt} equipamentos reais do SUAS (CRAS/CREAS/Centro POP) ingeridos via CadSUAS/MDS (coleta UF {} truncada: {}).",
                        m.uf,
                        reasons.join("; ")
                    )
                } else {
                    format!(
                        "{cnt} equipamentos reais do SUAS (CRAS/CREAS/Centro POP) ingeridos via CadSUAS/MDS."
                    )
                };
                let outcome = OfficialFetchOutcome::Ingested {
                    items: cnt,
                    reference_year: Some(2026),
                    source_url: String::from(CADSUAS_FORM_URL),
                    payload_sha256: combined_hash.clone().unwrap_or_default(),
                    detail,
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    &outcome,
                    |&n| n as i64,
                    &now,
                    &meta,
                )?;
            } else if uf_complete {
                muns_measured_zero += 1;
                let outcome: OfficialFetchOutcome<usize> = OfficialFetchOutcome::MeasuredZero {
                    reference_year: Some(2026),
                    source_url: String::from(CADSUAS_FORM_URL),
                    payload_sha256: combined_hash.clone().unwrap_or_default(),
                    detail: String::from(
                        "Consulta oficial ao CadSUAS/MDS concluída (HTTP 200) com 0 unidades CRAS/CREAS/Centro POP registradas para este município (zero medido).",
                    ),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    &outcome,
                    |_| 0,
                    &now,
                    &meta,
                )?;
            } else {
                muns_unavail += 1;
                let detail = if let Some(reasons) = trunc_reasons {
                    format!(
                        "Coleta CadSUAS/MDS para UF {} foi truncada ({}); 0 unidades localizadas para este município, não sendo possível certificar zero medido.",
                        m.uf,
                        reasons.join("; ")
                    )
                } else {
                    String::from(
                        "Modo offline sem cache local em data/raw/suas/ ou indisponibilidade temporária do CadSUAS/MDS.",
                    )
                };
                let outcome: OfficialFetchOutcome<usize> = OfficialFetchOutcome::SourceUnavailable {
                    source_url: String::from(CADSUAS_FORM_URL),
                    detail,
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    &outcome,
                    |_| 0,
                    &now,
                    &meta,
                )?;
            }
        }

        Ok((
            facilities_upserted,
            bairro_matches,
            muns_ingested,
            muns_measured_zero,
            muns_unavail,
        ))
    })?;

    let status = if muns_ingested > 0 {
        "ingested"
    } else if muns_measured_zero > 0 {
        "measured_zero"
    } else {
        "source_unavailable"
    };

    let detail = if status == "source_unavailable" {
        let mut trunc_desc: Vec<String> = uf_truncations
            .iter()
            .map(|(uf, r)| format!("{uf} ({})", r.join("; ")))
            .collect();
        trunc_desc.sort();
        format!(
            "Nenhum dado SUAS obtido (UFs indisponíveis: {}; UFs truncadas: {}; verifique conectividade ou coloque CSV oficial em {}).",
            if ufs_failed.is_empty() {
                String::from("nenhuma")
            } else {
                ufs_failed.join(", ")
            },
            if trunc_desc.is_empty() {
                String::from("nenhuma")
            } else {
                trunc_desc.join(", ")
            },
            cache_dir.display()
        )
    } else {
        format!(
            "{facilities_upserted} equipamentos reais do SUAS (CRAS/CREAS/Centro POP) sincronizados em {muns_ingested} municípios ({bairro_matches} vinculados a bairros oficiais IBGE)."
        )
    };

    Ok(AxisBSyncReport {
        source_code: String::from("censo_suas_mds"),
        source_label: String::from(source_label),
        status: String::from(status),
        source_url: String::from(CADSUAS_FORM_URL),
        cache_path: used_cache_path,
        payload_sha256: combined_hash,
        reference_year: if status == "source_unavailable" {
            None
        } else {
            Some(2026)
        },
        uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
        records_read: all_units.len(),
        facilities_upserted,
        authorities_upserted: 0,
        community_orgs_upserted: 0,
        bairro_matches,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_measured_zero,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: muns_unavail,
        detail,
    })
}



#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use crate::connectors::test_helpers::setup_axis_b_test_db;

    #[test]
    fn cadsuas_html_parsers_extract_real_mds_records() {
        let list_html = r#"
            <span class="pagebanner"> 355 itens encontrados.<span class="pagelinks">
              <a href="?d-5461696-p=18">última</a>
            </span></span>
            <table id="entidadeList">
              <tbody>
                <tr class="odd">
                  <td></td>
                  <td><a href="visualizarEntidadeConsultaExterna.html?aba=dados_cadastrais&codigo=136224"> CRAS Campina do Barreto </a></td>
                  <td>26116004478</td>
                  <td>PE</td>
                  <td>RECIFE</td>
                </tr>
                <tr class="even">
                  <td></td>
                  <td><a href="visualizarEntidadeConsultaExterna.html?aba=dados_cadastrais&codigo=136230"> CRAS Alto do Mand&#xFA; </a></td>
                  <td>26116004480</td>
                  <td>PE</td>
                  <td>RECIFE</td>
                </tr>
              </tbody>
            </table>
        "#;
        assert_eq!(parse_cadsuas_total_pages(list_html), 18);
        let parsed = parse_cadsuas_list_html(list_html, "CRAS");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].identificador, "26116004478");
        assert_eq!(parsed[0].ibge_code.as_deref(), Some("261160"));
        assert_eq!(parsed[0].cadsuas_codigo.as_deref(), Some("136224"));
        assert_eq!(parsed[1].name, "CRAS Alto do Mandú");

        let detail_html = r#"
            <div>Endere&ccedil;o: RUA M&#xE1;rio Lib&#xF3;rio, 0, Campina do Barreto, CEP: 52.121-000, RECIFE/PE
            Telefone: (81) 3232-7897 E-mail Institucional: Oculto</div>
        "#;
        let (addr, bairro, cep, phone) = parse_cadsuas_address_html(detail_html);
        assert!(addr.as_deref().unwrap_or("").contains("Mário Libório"));
        assert_eq!(bairro.as_deref(), Some("Campina do Barreto"));
        assert_eq!(cep.as_deref(), Some("52121-000"));
        assert_eq!(phone.as_deref(), Some("(81) 3232-7897"));
    }

    #[tokio::test]
    async fn sync_suas_mds_offline_from_cached_json_and_idempotent() {
        let (base, db) = setup_axis_b_test_db("suas");
        let raw_dir = base.join("raw");
        let suas_dir = raw_dir.join("suas");
        std::fs::create_dir_all(&suas_dir).expect("mkdir suas");

        let cached_pe = json!([
            {
                "identificador": "26116004478",
                "cadsuas_codigo": "136224",
                "name": "CRAS Campina do Barreto",
                "suas_kind": "CRAS",
                "uf": "PE",
                "municipio": "RECIFE",
                "ibge_code": "261160",
                "address": "RUA Mário Libório, 0, Campina do Barreto, CEP: 52.121-000, RECIFE/PE",
                "bairro": "Campina do Barreto",
                "cep": "52121-000",
                "phone": "(81) 3232-7897",
                "lat": null,
                "lon": null
            },
            {
                "identificador": "26116009991",
                "cadsuas_codigo": "200101",
                "name": "Centro POP Glória",
                "suas_kind": "CENTRO_POP",
                "uf": "PE",
                "municipio": "RECIFE",
                "ibge_code": "261160",
                "address": "Rua da Aurora, 100, Boa Vista, RECIFE/PE",
                "bairro": "Boa Vista",
                "cep": "50050-000",
                "phone": null,
                "lat": null,
                "lon": null
            }
        ]);
        std::fs::write(
            suas_dir.join("cadsuas_pe.json"),
            serde_json::to_vec_pretty(&cached_pe).expect("json"),
        )
        .expect("write cache");

        let rep = sync_suas_mds(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync suas");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.facilities_upserted, 2);
        assert_eq!(rep.bairro_matches, 2);
        assert!(rep.payload_sha256.is_some());

        // Executa uma segunda vez para confirmar idempotência via ON CONFLICT(id) DO UPDATE
        let rep2 = sync_suas_mds(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync suas 2");
        assert_eq!(rep2.facilities_upserted, 2);

        let conn = open_connection(&db).expect("open");
        let tid_pop: String = conn
            .query_row(
                "SELECT territory_id FROM public_facilities WHERE id = 'fac-suas-26116009991'",
                [],
                |r| r.get(0),
            )
            .expect("pop fac");
        assert_eq!(tid_pop, "br-pe-recife-boa-vista");

        let prov_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'censo_suas_mds'",
                [],
                |r| r.get(0),
            )
            .expect("prov");
        assert_eq!(prov_status, "ingested");

        // UF sem unidades no CadSUAS (JSON vazio []) -> measured_zero, jamais entity_omission_verified
        std::fs::write(suas_dir.join("cadsuas_sp.json"), b"[]").expect("write empty sp");
        let rep_sp = sync_suas_mds(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sync suas sp");
        assert_eq!(rep_sp.status, "measured_zero");
        assert_eq!(rep_sp.municipalities_measured_zero, 1);
        assert_eq!(rep_sp.municipalities_omission_verified, 0);
        let sp_prov: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-campinas' AND source_code = 'censo_suas_mds'",
                [],
                |r| r.get(0),
            )
            .expect("sp prov");
        assert_eq!(sp_prov, "measured_zero");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn sync_suas_mds_truncated_cache_never_emits_measured_zero() {
        let (base, db) = setup_axis_b_test_db("suas_truncated");
        let raw_dir = base.join("raw");
        let suas_dir = raw_dir.join("suas");
        std::fs::create_dir_all(&suas_dir).expect("mkdir suas");

        // Cache PE truncado contendo apenas 1 unidade em Recife e nenhuma em outros municípios da UF
        let cached_pe = json!({
            "units": [
                {
                    "identificador": "26116004478",
                    "cadsuas_codigo": "136224",
                    "name": "CRAS Campina do Barreto",
                    "suas_kind": "CRAS",
                    "uf": "PE",
                    "municipio": "RECIFE",
                    "ibge_code": "261160",
                    "address": null,
                    "bairro": "Campina do Barreto",
                    "cep": null,
                    "phone": null,
                    "lat": null,
                    "lon": null
                }
            ],
            "is_truncated": true,
            "truncation_reasons": ["pagination_cap_120(tipo=05,max_pages=135)"]
        });
        std::fs::write(
            suas_dir.join("cadsuas_pe.json"),
            serde_json::to_vec_pretty(&cached_pe).expect("json"),
        )
        .expect("write pe cache");

        // Cache SP truncado e vazio -> Jamais deve emitir MeasuredZero!
        let cached_sp = json!({
            "units": [],
            "is_truncated": true,
            "truncation_reasons": ["mid_pagination_error(tipo=05,page=2,status=500)"]
        });
        std::fs::write(
            suas_dir.join("cadsuas_sp.json"),
            serde_json::to_vec_pretty(&cached_sp).expect("json"),
        )
        .expect("write sp cache");

        let rep_pe = sync_suas_mds(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync pe");
        assert_eq!(rep_pe.status, "ingested");
        assert_eq!(rep_pe.municipalities_measured_zero, 0);

        let conn = open_connection(&db).expect("open");
        let (pe_status, pe_trunc, pe_detail): (String, i64, String) = conn
            .query_row(
                "SELECT status, is_truncated, detail FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'censo_suas_mds'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("pe prov");
        assert_eq!(pe_status, "ingested");
        assert_eq!(pe_trunc, 1);
        assert!(pe_detail.contains("pagination_cap_120"));

        let rep_sp = sync_suas_mds(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sync sp");
        assert_eq!(rep_sp.status, "source_unavailable");
        assert_eq!(rep_sp.municipalities_measured_zero, 0);
        assert_eq!(rep_sp.municipalities_unavailable, 1);

        let (sp_status, sp_trunc, sp_detail): (String, i64, String) = conn
            .query_row(
                "SELECT status, is_truncated, detail FROM territory_data_provenance
                 WHERE territory_id = 'br-sp-campinas' AND source_code = 'censo_suas_mds'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("sp prov");
        assert_eq!(sp_status, "source_unavailable");
        assert_eq!(sp_trunc, 1);
        assert!(sp_detail.contains("mid_pagination_error"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fetch_cadsuas_uf_live_tracks_pagination_mid_error_and_enrich_truncation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock_server(
            handler: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
        ) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handler = std::sync::Arc::new(handler);
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let h = handler.clone();
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (status, body) = h(path);
                        let reason = if status == 200 { "OK" } else { "Internal Server Error" };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            });
            format!("http://{addr}")
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("no_proxy client");
        let mut active = HashSet::new();
        active.insert(String::from("261160"));

        // 1) Hitting page cap + MAX_CADSUAS_DETAIL_ENRICH_PER_UF (80) cap
        let base_cap = spawn_mock_server(|path| {
            if path.starts_with("/form") {
                return (200, String::from("<html>ok</html>"));
            }
            if path.starts_with("/detail") {
                return (200, String::from("<div>Endereço: Rua A, 1, Centro, CEP: 50000-000, RECIFE/PE</div>"));
            }
            if path.contains("tipoEntidade.id=05") {
                let mut rows = String::new();
                for i in 0..85 {
                    let id = format!("261160{:05}", i + 1);
                    let code = 1000 + i;
                    rows.push_str(&format!(
                        "<tr><td></td><td><a href=\"?codigo={code}\">CRAS {i}</a></td><td>{id}</td><td>PE</td><td>RECIFE</td></tr>"
                    ));
                }
                return (
                    200,
                    format!(
                        "<a href=\"?d-5461696-p=5\">5</a><table id=\"entidadeList\"><tbody>{rows}</tbody></table>"
                    ),
                );
            }
            (200, String::from("<table id=\"entidadeList\"><tbody></tbody></table>"))
        })
        .await;

        let res_cap = fetch_cadsuas_uf_live_with_endpoints(
            &client,
            "PE",
            &active,
            &format!("{base_cap}/form"),
            &format!("{base_cap}/search"),
            &format!("{base_cap}/detail"),
            2, // simula cap de paginação com max_pages=5
        )
        .await
        .expect("cap fetch");
        assert!(res_cap.is_truncated);
        assert!(res_cap.truncation_reasons.iter().any(|r| r.contains("pagination_cap_2")));
        assert!(res_cap.truncation_reasons.iter().any(|r| r.contains("detail_enrich_cap_80")));

        // 2) Mid-pagination HTTP 500 error after page 1
        let base_err = spawn_mock_server(|path| {
            if path.starts_with("/form") {
                return (200, String::from("<html>ok</html>"));
            }
            if path.contains("tipoEntidade.id=05") && path.contains("d-5461696-p=1") {
                return (
                    200,
                    String::from("<a href=\"?d-5461696-p=2\">2</a><table id=\"entidadeList\"><tbody><tr><td></td><td><a href=\"?codigo=555\">CRAS P1</a></td><td>26116000001</td><td>PE</td><td>RECIFE</td></tr></tbody></table>"),
                );
            }
            if path.contains("tipoEntidade.id=05") && path.contains("d-5461696-p=2") {
                return (500, String::from("server error"));
            }
            (200, String::from("<table id=\"entidadeList\"><tbody></tbody></table>"))
        })
        .await;

        let res_err = fetch_cadsuas_uf_live_with_endpoints(
            &client,
            "PE",
            &HashSet::new(),
            &format!("{base_err}/form"),
            &format!("{base_err}/search"),
            &format!("{base_err}/detail"),
            120,
        )
        .await
        .expect("mid err fetch");
        assert!(res_err.is_truncated);
        assert_eq!(res_err.units.len(), 1);
        assert!(res_err.truncation_reasons.iter().any(|r| r.contains("mid_pagination_error")));
    }

    #[test]
    fn csv_without_tipo_never_coerces_unknown_unit_to_cras() {
        let tmp_dir = std::env::temp_dir().join(format!("capiba_suas_csv_{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tmp_csv = tmp_dir.join("CRAS_sample.csv");
        let csv = "codigo;nome;uf;municipio;ibge\n101;Unidade Comunitaria XYZ;PE;Recife;2611606\n102;CRAS Boa Viagem;PE;Recife;2611606\n";
        std::fs::write(&tmp_csv, csv).unwrap();
        let units = parse_suas_csv_file(&tmp_csv).expect("parse suas csv");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].suas_kind, "PENDING_CLASSIFICATION");
        assert_eq!(units[0].facility_type(), "other");
        assert_eq!(units[1].suas_kind, "CRAS");
        assert_eq!(units[1].facility_type(), "cras");
    }

}
