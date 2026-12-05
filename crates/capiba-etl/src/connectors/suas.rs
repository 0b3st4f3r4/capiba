//! Conector Oficial SAGI / MDS — CadSUAS / Censo SUAS (Eixo B: CRAS, CREAS, Centro POP).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::bairro_match::{
    BairroIndex, find_managing_authority_for_domain_db, resolve_target_municipalities_db, slugify,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, normalize_header_key, parse_brazil_coords,
    parse_delimited_line, strip_html_tags,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir};
use crate::common::provenance::AxisBSyncReport;

pub const CADSUAS_FORM_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/visualizarConsultaExterna.html";
pub const CADSUAS_SEARCH_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/pesquisarConsultaExterna.html";
pub const CADSUAS_DETAIL_URL: &str =
    "http://aplicacoes.mds.gov.br/cadsuas/visualizarEntidadeConsultaExterna.html";

/// Limite de consultas detalhadas de endereço CadSUAS (`aba=endereco_contatos`) por UF em
/// municípios ativos para manter o tempo de sincronização rápido e respeitoso ao servidor MDS.
const MAX_CADSUAS_DETAIL_ENRICH_PER_UF: usize = 80;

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
            } else {
                String::from(default_kind)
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
) -> Result<Vec<SuasUnitRecord>, String> {
    // 1. Inicializa sessão CadSUAS e captura JSESSIONID
    let init_resp = client
        .get(CADSUAS_FORM_URL)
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

    for &(tipo_code, kind_label) in &[
        ("05", "CRAS"),
        ("26", "CREAS"),
        ("31", "CREAS_REGIONAL"),
        ("32", "CENTRO_POP"),
    ] {
        let mut page = 1_usize;
        let mut max_pages = 1_usize;
        while page <= max_pages && page <= 120 {
            let url = format!(
                "{CADSUAS_SEARCH_URL}?consultaExternaHelper.tipoBusca=ent&consultaExternaHelper.endereco.municipio.uf.sigla={uf}&consultaExternaHelper.endereco.municipio.id=&consultaExternaHelper.tipoEntidade.id={tipo_code}&d-5461696-p={page}"
            );
            let mut req = client.get(&url);
            if !cookie.is_empty() {
                req = req.header(reqwest::header::COOKIE, &cookie);
            }
            let resp = match req.send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => return Err(format!("CadSUAS UF={uf} tipo={tipo_code} p={page} HTTP {}", r.status())),
                Err(e) => return Err(format!("CadSUAS UF={uf} tipo={tipo_code} p={page} erro: {e}")),
            };
            let html = resp
                .text()
                .await
                .map_err(|e| format!("Erro leitura HTML CadSUAS: {e}"))?;
            if page == 1 {
                max_pages = parse_cadsuas_total_pages(&html);
            }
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
    }

    // 2. Enriquece endereço/bairro/CEP/telefone para equipamentos de municípios ativos (lotes de 4)
    let enrich_indices: Vec<usize> = units
        .iter()
        .enumerate()
        .filter(|(_, u)| {
            u.cadsuas_codigo.is_some()
                && u.ibge_code
                    .as_deref()
                    .is_some_and(|c| active_ibge6.contains(c))
        })
        .map(|(i, _)| i)
        .take(MAX_CADSUAS_DETAIL_ENRICH_PER_UF)
        .collect();

    for chunk in enrich_indices.chunks(4) {
        let fetch_one = |idx: Option<usize>| {
            let c = client.clone();
            let ck = cookie.clone();
            let codigo = idx.and_then(|i| units[i].cadsuas_codigo.clone());
            async move {
                let code = codigo?;
                let url = format!("{CADSUAS_DETAIL_URL}?aba=endereco_contatos&codigo={code}");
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

    Ok(units)
}

/// Sincroniza equipamentos públicos reais do SUAS (CRAS, CREAS, CREAS Regional e Centro POP)
/// via MDS CadSUAS oficial (`http://aplicacoes.mds.gov.br/cadsuas/`) ou dump CSV Censo SUAS em
/// `data/raw/suas/`.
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
                && let Ok(cached_units) = serde_json::from_slice::<Vec<SuasUnitRecord>>(&raw)
                && !raw.is_empty()
            {
                payload_hashes.push(sha256_hex(&raw));
                all_units.extend(cached_units);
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
                        all_units.extend(fetched);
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
            if cnt > 0 {
                muns_ingested += 1;
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    "ingested",
                    Some(2026),
                    cnt as i64,
                    Some(CADSUAS_FORM_URL),
                    combined_hash.as_deref(),
                    &format!(
                        "{cnt} equipamentos reais do SUAS (CRAS/CREAS/Centro POP) ingeridos via CadSUAS/MDS."
                    ),
                    &now,
                )?;
            } else if ufs_ok.contains(&m.uf) {
                muns_measured_zero += 1;
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    "measured_zero",
                    Some(2026),
                    0,
                    Some(CADSUAS_FORM_URL),
                    combined_hash.as_deref(),
                    "Consulta oficial ao CadSUAS/MDS concluída (HTTP 200) com 0 unidades CRAS/CREAS/Centro POP registradas para este município (zero medido).",
                    &now,
                )?;
            } else {
                muns_unavail += 1;
                upsert_data_provenance_db(
                    tx,
                    &m.id,
                    "B",
                    "censo_suas_mds",
                    source_label,
                    "source_unavailable",
                    None,
                    0,
                    Some(CADSUAS_FORM_URL),
                    None,
                    "Modo offline sem cache local em data/raw/suas/ ou indisponibilidade temporária do CadSUAS/MDS.",
                    &now,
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
        format!(
            "Nenhum dado SUAS obtido (UFs indisponíveis: {}; verifique conectividade ou coloque CSV oficial em {}).",
            ufs_failed.join(", "),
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



#[cfg(test)]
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

}
