//! Conector Oficial INEP / MEC — Censo Escolar (Eixo B: Escolas e Creches Públicas
//! via ZIP streaming + importador CSV batch).

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde_json::json;

use crate::common::neighborhood_match::{
    BairroIndex, TargetMunicipalities, find_managing_authority_for_domain_db,
    resolve_target_municipalities_db,
};
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, is_valid_zip_file, parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::{AxisBSyncReport, BatchImportReport};

pub const INEP_CENSO_ESCOLAR_2024_ZIP_URL: &str =
    "http://download.inep.gov.br/dados_abertos/microdados_censo_escolar_2024.zip";
pub const INEP_CENSO_ESCOLAR_2024_HTTPS_URL: &str =
    "https://download.inep.gov.br/dados_abertos/microdados_censo_escolar_2024.zip";
pub const INEP_PORTAL_URL: &str =
    "https://www.gov.br/inep/pt-br/acesso-a-informacao/dados-abertos/microdados/censo-escolar";


fn classify_inep_facility_type(name: &str, has_creche_flag: bool) -> &'static str {
    if !has_creche_flag {
        return "school";
    }
    let norm = normalize_pt_ascii(name);
    if norm.contains("creche")
        || norm.contains("cmei")
        || norm.contains("cei ")
        || norm.starts_with("cei ")
        || norm.contains("bercario")
        || norm.contains("educacao infantil")
    {
        "daycare"
    } else {
        "school"
    }
}

#[derive(Default, Clone, Copy)]
struct InepMunCounts {
    active_schools: usize,
    inactive_schools: usize,
    missing_matriculas_basica: usize,
}

struct InepStreamResult {
    rows_read: usize,
    upserted: usize,
    bairro_matches: usize,
    ref_year: i64,
    counts_by_mun: HashMap<String, InepMunCounts>,
}

fn ingest_inep_csv_stream<R: Read>(
    reader: R,
    tx: &impl SqlExec,
    targets: &TargetMunicipalities,
    bairro_index: &BairroIndex,
    auth_by_mun: &HashMap<String, Option<String>>,
    source_url: &str,
    now: &str,
) -> StoreResult<InepStreamResult> {
    let mut buf_reader = BufReader::with_capacity(131_072, reader);
    let mut header_bytes = Vec::new();
    buf_reader
        .read_until(b'\n', &mut header_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV INEP: {e}")))?;
    let header_line = decode_latin1_or_utf8(&header_bytes);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line.trim_end(), delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| {
            (
                h.trim()
                    .trim_start_matches('\u{feff}')
                    .to_uppercase(),
                i,
            )
        })
        .collect();

    let req_col = |name: &str| -> StoreResult<usize> {
        headers
            .get(name)
            .copied()
            .ok_or_else(|| StoreError::BadRequest(format!("Coluna INEP ausente: {name}")))
    };

    let i_cod = req_col("CO_ENTIDADE")?;
    let i_nome = req_col("NO_ENTIDADE")?;
    let i_mun = req_col("CO_MUNICIPIO")?;
    let i_dep = req_col("TP_DEPENDENCIA")?;
    let i_ano = headers.get("NU_ANO_CENSO").copied();
    let i_sit = headers.get("TP_SITUACAO_FUNCIONAMENTO").copied();
    let i_end = headers.get("DS_ENDERECO").copied();
    let i_num = headers.get("NU_ENDERECO").copied();
    let i_bai = headers.get("NO_BAIRRO").copied();
    let i_cep = headers.get("CO_CEP").copied();
    let i_ddd = headers.get("NU_DDD").copied();
    let i_tel = headers.get("NU_TELEFONE").copied();
    let i_loc = headers.get("TP_LOCALIZACAO").copied();
    let i_loc_dif = headers.get("TP_LOCALIZACAO_DIFERENCIADA").copied();
    let i_mat = headers.get("QT_MAT_BAS").copied();
    let i_mat_cre = headers.get("QT_MAT_INF_CRE").copied();
    let i_agua = headers.get("IN_AGUA_POTAVEL").copied();
    let i_energia = headers.get("IN_ENERGIA_REDE_PUBLICA").copied();
    let i_esgoto = headers.get("IN_ESGOTO_REDE_PUBLICA").copied();
    let i_internet_al = headers.get("IN_INTERNET_ALUNOS").copied();
    let i_acess_inex = headers.get("IN_ACESSIBILIDADE_INEXISTENTE").copied();
    let acess_cols: Vec<usize> = headers
        .iter()
        .filter(|(k, _)| {
            k.starts_with("IN_ACESSIBILIDADE_") && k.as_str() != "IN_ACESSIBILIDADE_INEXISTENTE"
        })
        .map(|(_, &idx)| idx)
        .collect();
    let i_creche = headers
        .get("IN_INF_CRE")
        .or_else(|| headers.get("IN_COMUM_CRECHE"))
        .copied();

    #[derive(Default)]
    struct MunInfraAgg {
        active_schools: usize,
        paralisadas: usize,
        extintas: usize,
        agua_potavel: usize,
        energia: usize,
        esgoto: usize,
        internet_alunos: usize,
        acessibilidade: usize,
        diferenciadas: usize,
        matriculas_basica: i64,
        matriculas_basica_present: usize,
        matriculas_basica_ausentes: usize,
        matriculas_creche: i64,
    }

    let mut rows_read = 0_usize;
    let mut upserted = 0_usize;
    let mut bairro_matches = 0_usize;
    let mut found_ref_year: Option<i64> = None;
    let mut counts_by_mun: HashMap<String, InepMunCounts> = HashMap::new();
    let mut agg_by_mun: HashMap<String, MunInfraAgg> = HashMap::new();

    let mut line_bytes = Vec::with_capacity(2048);
    loop {
        line_bytes.clear();
        let n = buf_reader
            .read_until(b'\n', &mut line_bytes)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha CSV INEP: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_latin1_or_utf8(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        rows_read += 1;
        let cols = parse_delimited_line(trimmed, delim);

        let row_year = i_ano
            .and_then(|ia| cols.get(ia))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|yr| (2020..=2035).contains(yr));
        if let Some(yr) = row_year {
            found_ref_year = Some(found_ref_year.map_or(yr, |cur| cur.max(yr)));
        }
        let row_ref_year = row_year.or(found_ref_year).unwrap_or(2024);

        // Anti-Wald (P2): ingere escolas ativas (1), paralisadas (2) e extintas (3)
        // para não apagar rastros de fechamento/paralisação na análise territorial.
        let sit_code = i_sit
            .and_then(|is| cols.get(is))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("1");
        let operational_status = match sit_code {
            "1" => "ativa",
            "2" => "paralisada",
            "3" => "extinta",
            _ => continue,
        };
        let dep = cols.get(i_dep).map(String::as_str).unwrap_or("").trim();
        let sphere = match dep {
            "1" => "federal",
            "2" => "state",
            "3" => "municipal",
            _ => continue, // exclui escolas privadas (4)
        };
        let co_mun = cols.get(i_mun).map(String::as_str).unwrap_or("").trim();
        let Some(mun) = targets.get_by_ibge(co_mun) else {
            continue;
        };
        let co_ent = cols.get(i_cod).map(String::as_str).unwrap_or("").trim();
        let nome = cols.get(i_nome).map(String::as_str).unwrap_or("").trim();
        if co_ent.is_empty() || nome.is_empty() {
            continue;
        }

        let has_creche = i_creche
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            == Some("1");
        let ftype = classify_inep_facility_type(nome, has_creche);

        let raw_bairro = i_bai
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let resolved_tid = bairro_index.resolve(&mun.id, raw_bairro);
        if resolved_tid != mun.id {
            bairro_matches += 1;
        }

        let raw_end = i_end
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let raw_num = i_num
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let addr = match (raw_end, raw_num, raw_bairro) {
            (Some(e), Some(num), Some(b)) => format!("{e}, {num} — {b}"),
            (Some(e), None, Some(b)) => format!("{e} — {b}"),
            (Some(e), Some(num), None) => format!("{e}, {num}"),
            (Some(e), None, None) => e.to_owned(),
            (None, _, Some(b)) => format!("{b} — {}/{}", mun.name, mun.uf),
            (None, _, None) => format!("{}/{} (Censo Escolar INEP)", mun.name, mun.uf),
        };

        let phone = match (
            i_ddd.and_then(|i| cols.get(i)).map(|s| s.trim()).filter(|s| !s.is_empty()),
            i_tel.and_then(|i| cols.get(i)).map(|s| s.trim()).filter(|s| !s.is_empty()),
        ) {
            (Some(d), Some(t)) => Some(format!("({d}) {t}")),
            (None, Some(t)) => Some(t.to_owned()),
            _ => None,
        };
        let cep = i_cep
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| s.len() >= 8);
        let enrollments = i_mat
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok());
        let location_kind = match i_loc.and_then(|i| cols.get(i)).map(|s| s.trim()) {
            Some("1") => "urbana",
            Some("2") => "rural",
            _ => "nao_informada",
        };
        let dif_code = i_loc_dif.and_then(|i| cols.get(i)).map(|s| s.trim()).unwrap_or("");
        let loc_diferenciada = match dif_code {
            "1" => "assentamento",
            "2" => "terra_indigena",
            "3" => "quilombola",
            "8" => "povos_tradicionais",
            "0" | "" => "nao_diferenciada",
            _ => "outra_diferenciada",
        };
        let is_flag_1 = |idx_opt: Option<usize>| {
            idx_opt
                .and_then(|i| cols.get(i))
                .map(|s| s.trim())
                == Some("1")
        };
        let has_agua = is_flag_1(i_agua);
        let has_energia = is_flag_1(i_energia);
        let has_esgoto = is_flag_1(i_esgoto);
        let has_internet_al = is_flag_1(i_internet_al);
        let has_acess = i_acess_inex
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            == Some("0")
            || acess_cols.iter().any(|&idx| {
                cols.get(idx).map(|s| s.trim()) == Some("1")
            });
        let mat_creche = i_mat_cre
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);

        let managing_auth = if sphere == "municipal" {
            auth_by_mun.get(&mun.id).and_then(|o| o.as_deref())
        } else {
            None
        };

        let fid = format!("fac-inep-{co_ent}");
        let meta = json!({
            "inep_code": co_ent,
            "reference_year": row_ref_year,
            "tp_dependencia": dep,
            "tp_situacao_funcionamento": sit_code,
            "operational_status": operational_status,
            "localizacao": location_kind,
            "localizacao_diferenciada": loc_diferenciada,
            "oferece_creche": has_creche,
            "matriculas_basica": enrollments,
            "matriculas_creche": mat_creche,
            "agua_potavel": has_agua,
            "energia_rede_publica": has_energia,
            "esgoto_rede_publica": has_esgoto,
            "internet_alunos": has_internet_al,
            "acessibilidade": has_acess,
            "bairro_raw": raw_bairro,
            "cep": cep,
            "telefone": phone,
            "source_url": source_url,
        })
        .to_string();

        tx.execute(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                managing_authority_id, name, address, lat, lon, source_name, external_id,
                metadata_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'educacao', ?5, ?6, ?7, NULL, NULL,
                       'INEP/MEC — Censo Escolar (Oficial)', ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                territory_id = excluded.territory_id,
                facility_type = excluded.facility_type,
                managing_sphere = excluded.managing_sphere,
                managing_authority_id = COALESCE(excluded.managing_authority_id, public_facilities.managing_authority_id),
                name = excluded.name,
                address = excluded.address,
                source_name = excluded.source_name,
                external_id = excluded.external_id,
                metadata_json = excluded.metadata_json,
                updated_at = excluded.updated_at",
            &[
                SqlParam::from(&fid),
                SqlParam::from(&resolved_tid),
                SqlParam::from(ftype),
                SqlParam::from(sphere),
                SqlParam::from(managing_auth),
                SqlParam::from(nome),
                SqlParam::from(&addr),
                SqlParam::from(co_ent),
                SqlParam::from(&meta),
                SqlParam::from(now),
            ],
        )?;
        upserted += 1;
        let mun_cnt = counts_by_mun.entry(mun.id.clone()).or_default();
        let agg = agg_by_mun.entry(mun.id.clone()).or_default();
        match sit_code {
            "1" => {
                mun_cnt.active_schools += 1;
                agg.active_schools += 1;
                if has_agua {
                    agg.agua_potavel += 1;
                }
                if has_energia {
                    agg.energia += 1;
                }
                if has_esgoto {
                    agg.esgoto += 1;
                }
                if has_internet_al {
                    agg.internet_alunos += 1;
                }
                if has_acess {
                    agg.acessibilidade += 1;
                }
                if matches!(dif_code, "1" | "2" | "3" | "8") {
                    agg.diferenciadas += 1;
                }
                if i_mat.is_some() {
                    if let Some(mat) = enrollments {
                        agg.matriculas_basica += mat.max(0);
                        agg.matriculas_basica_present += 1;
                    } else {
                        agg.matriculas_basica_ausentes += 1;
                        mun_cnt.missing_matriculas_basica += 1;
                    }
                }
                agg.matriculas_creche += mat_creche.max(0);
            }
            "2" => {
                mun_cnt.inactive_schools += 1;
                agg.paralisadas += 1;
            }
            "3" => {
                mun_cnt.inactive_schools += 1;
                agg.extintas += 1;
            }
            _ => {}
        }
    }

    let ref_year = found_ref_year.unwrap_or(2024);

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'INEP/MEC — Censo Escolar (Oficial)', ?6, ?7)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    for (tid, agg) in &agg_by_mun {
        let mut metrics: Vec<(&'static str, f64, &'static str)> = vec![
            ("inep_escolas_paralisadas_qtd", agg.paralisadas as f64, "escolas"),
            ("inep_escolas_extintas_qtd", agg.extintas as f64, "escolas"),
            ("inep_escolas_diferenciadas_qtd", agg.diferenciadas as f64, "escolas"),
        ];
        if agg.active_schools > 0 {
            let denom = agg.active_schools as f64;
            if i_agua.is_some() {
                metrics.push((
                    "inep_escolas_agua_potavel_pct",
                    (agg.agua_potavel as f64) * 100.0 / denom,
                    "%",
                ));
            }
            if i_energia.is_some() {
                metrics.push((
                    "inep_escolas_energia_pct",
                    (agg.energia as f64) * 100.0 / denom,
                    "%",
                ));
            }
            if i_esgoto.is_some() {
                metrics.push((
                    "inep_escolas_esgoto_pct",
                    (agg.esgoto as f64) * 100.0 / denom,
                    "%",
                ));
            }
            if i_internet_al.is_some() {
                metrics.push((
                    "inep_escolas_internet_alunos_pct",
                    (agg.internet_alunos as f64) * 100.0 / denom,
                    "%",
                ));
            }
            if i_acess_inex.is_some() || !acess_cols.is_empty() {
                metrics.push((
                    "inep_escolas_acessibilidade_pct",
                    (agg.acessibilidade as f64) * 100.0 / denom,
                    "%",
                ));
            }
            if i_mat.is_some() {
                if agg.matriculas_basica_present > 0 {
                    metrics.push((
                        "inep_matriculas_basica",
                        agg.matriculas_basica as f64,
                        "matriculas",
                    ));
                }
                metrics.push((
                    "inep_escolas_sem_matricula_qtd",
                    agg.matriculas_basica_ausentes as f64,
                    "escolas",
                ));
            }
            if i_mat_cre.is_some() {
                metrics.push((
                    "inep_matriculas_creche_0_3",
                    agg.matriculas_creche as f64,
                    "matriculas",
                ));
            }
        }
        for (key, val, unit) in metrics {
            if let Some(scaled) = crate::common::checked_scale_metric_x10000(val) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid.as_str()),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::from(now),
                    ],
                )?;
            }
        }
    }

    Ok(InepStreamResult {
        rows_read,
        upserted,
        bairro_matches,
        ref_year,
        counts_by_mun,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_inep_mun_provenance_db(
    tx: &impl SqlExec,
    tid: &str,
    source_label: &str,
    counts: InepMunCounts,
    ref_year: i64,
    source_url: &str,
    payload_hash: Option<&str>,
    now: &str,
) -> StoreResult<bool> {
    let total = counts.active_schools + counts.inactive_schools;
    let meta = ProvenanceMeta {
        source_total_records: Some(total as i64),
        is_truncated: false,
        reference_period: None,
        is_provisional: false,
        budget_basis: None,
    };
    if counts.active_schools > 0 {
        let mut detail = format!(
            "{} escolas e creches públicas ativas",
            counts.active_schools
        );
        if counts.inactive_schools > 0 {
            detail.push_str(&format!(" ({} paralisadas/extintas)", counts.inactive_schools));
        }
        if counts.missing_matriculas_basica > 0 {
            detail.push_str(&format!(
                ", {} sem QT_MAT_BAS",
                counts.missing_matriculas_basica
            ));
        }
        detail.push_str(&format!(" (Censo Escolar INEP {ref_year}) ingeridas em streaming."));
        upsert_data_provenance_with_meta_db(
            tx,
            tid,
            "B",
            "inep_censo_escolar",
            source_label,
            "ingested",
            Some(ref_year),
            counts.active_schools as i64,
            Some(source_url),
            payload_hash,
            &detail,
            now,
            &meta,
        )?;
        Ok(true)
    } else {
        let detail = if counts.inactive_schools > 0 {
            format!(
                "Microdados oficiais do Censo Escolar INEP {ref_year} processados com 0 escolas públicas ativas ({} paralisadas/extintas registradas; zero medido de escolas ativas).",
                counts.inactive_schools
            )
        } else {
            format!(
                "Microdados oficiais do Censo Escolar INEP {ref_year} processados com 0 escolas públicas ativas para este município (zero medido)."
            )
        };
        upsert_data_provenance_with_meta_db(
            tx,
            tid,
            "B",
            "inep_censo_escolar",
            source_label,
            "measured_zero",
            Some(ref_year),
            0,
            Some(source_url),
            payload_hash,
            &detail,
            now,
            &meta,
        )?;
        Ok(false)
    }
}

/// Sincroniza escolas e creches públicas reais do Censo Escolar INEP (`public_facilities`
/// `school` | `daycare`), com download streaming + cache ZIP/CSV em `data/raw/inep/` e match
/// automático ao bairro oficial IBGE.
#[cfg(feature = "sqlite")]
pub async fn sync_inep_schools(
    db_path: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_inep_schools_db(&db, raw_cache_dir, uf_filter, online).await
}

pub async fn sync_inep_schools_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AxisBSyncReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "inep");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache INEP: {e}")))?;

    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;

    let source_label = "INEP/MEC — Censo Escolar (Escolas e Creches Públicas)";

    // 1. Verifica se existe ZIP válido ou CSV já em cache em data/raw/inep/
    let mut cached_file: Option<PathBuf> = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            if !p.is_file() {
                return false;
            }
            match p.extension().and_then(|s| s.to_str()).map(str::to_lowercase).as_deref() {
                Some("zip") => is_valid_zip_file(p),
                Some("csv") => p.metadata().map(|m| m.len() > 0).unwrap_or(false),
                _ => false,
            }
        })
        .max_by_key(|p| p.metadata().map(|m| m.len()).unwrap_or(0));

    let mut used_url = String::from(INEP_CENSO_ESCOLAR_2024_ZIP_URL);
    let mut payload_hash: Option<String> = None;

    if let Some(ref p) = cached_file {
        payload_hash = Some(sha256_file(p)?);
    } else if online
        && let Ok(client) = build_http_client(90)
    {
        let dest = cache_dir.join("microdados_censo_escolar_2024.zip");
        if let Ok((actual_url, hash)) = stream_download_to_cache(
            &client,
            &[INEP_CENSO_ESCOLAR_2024_ZIP_URL, INEP_CENSO_ESCOLAR_2024_HTTPS_URL],
            &dest,
        )
        .await
            && is_valid_zip_file(&dest)
        {
            used_url = actual_url;
            payload_hash = Some(hash);
            cached_file = Some(dest);
        } else {
            let _ = std::fs::remove_file(&dest);
        }
    }

    let now = utc_now_iso();

    let Some(ref data_path) = cached_file else {
        db.in_transaction(|tx| {
            let meta = ProvenanceMeta::default();
            for m in &targets.list {
                upsert_data_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "B",
                    "inep_censo_escolar",
                    source_label,
                    "source_unavailable",
                    None,
                    0,
                    Some(INEP_PORTAL_URL),
                    None,
                    "Modo offline sem microdados em data/raw/inep/ ou download.inep.gov.br temporariamente indisponível.",
                    &now,
                    &meta,
                )?;
            }
            Ok(())
        })?;
        return Ok(AxisBSyncReport {
            source_code: String::from("inep_censo_escolar"),
            source_label: String::from(source_label),
            status: String::from("source_unavailable"),
            source_url: String::from(INEP_PORTAL_URL),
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
            detail: format!(
                "Microdados INEP não encontrados em {} e download indisponível.",
                cache_dir.display()
            ),
        });
    };

    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_index = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let mut auth_by_mun: HashMap<String, Option<String>> = HashMap::new();
    for m in &targets.list {
        auth_by_mun.insert(
            m.id.clone(),
            find_managing_authority_for_domain_db(db, &m.id, "educacao"),
        );
    }

    let (
        records_read,
        facilities_upserted,
        bairro_matches,
        ref_year,
        muns_ingested,
        muns_measured_zero,
    ) = db.in_transaction(|tx| {
        let is_zip = data_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"));

        let stream_res = if is_zip {
            let zf = File::open(data_path)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir ZIP INEP: {e}")))?;
            let mut archive = crate::common::zip::open_zip_archive(zf, "INEP")?;
            let csv_idx = (0..archive.len())
                .filter_map(|i| {
                    let entry = archive.by_index(i).ok()?;
                    let name_low = entry.name().ok()?.to_lowercase();
                    if !name_low.ends_with(".csv") {
                        return None;
                    }
                    let prio = if name_low.contains("ed_basica") { 2 } else { 1 };
                    Some((i, prio, entry.size()))
                })
                .max_by_key(|&(_, prio, sz)| (prio, sz))
                .map(|(i, _, _)| i)
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from("Nenhum CSV encontrado no ZIP do INEP."))
                })?;
            let entry = archive
                .by_index(csv_idx)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir CSV no ZIP INEP: {e}")))?;
            ingest_inep_csv_stream(
                entry,
                tx,
                &targets,
                &bairro_index,
                &auth_by_mun,
                &used_url,
                &now,
            )?
        } else {
            let f = File::open(data_path)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir CSV INEP: {e}")))?;
            ingest_inep_csv_stream(
                f,
                tx,
                &targets,
                &bairro_index,
                &auth_by_mun,
                &used_url,
                &now,
            )?
        };
        let records_read = stream_res.rows_read;
        let facilities_upserted = stream_res.upserted;
        let bairro_matches = stream_res.bairro_matches;
        let ref_year = stream_res.ref_year;
        let counts_by_mun = stream_res.counts_by_mun;

        let mut muns_ingested = 0_usize;
        let mut muns_measured_zero = 0_usize;

        for m in &targets.list {
            let counts = counts_by_mun.get(&m.id).copied().unwrap_or_default();
            if record_inep_mun_provenance_db(
                tx,
                &m.id,
                source_label,
                counts,
                ref_year,
                &used_url,
                payload_hash.as_deref(),
                &now,
            )? {
                muns_ingested += 1;
            } else {
                muns_measured_zero += 1;
            }
        }

        Ok((
            records_read,
            facilities_upserted,
            bairro_matches,
            ref_year,
            muns_ingested,
            muns_measured_zero,
        ))
    })?;

    let status = if muns_ingested > 0 {
        "ingested"
    } else {
        "measured_zero"
    };

    Ok(AxisBSyncReport {
        source_code: String::from("inep_censo_escolar"),
        source_label: String::from(source_label),
        status: String::from(status),
        source_url: used_url,
        cache_path: Some(data_path.display().to_string()),
        payload_sha256: payload_hash,
        reference_year: Some(ref_year),
        uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
        records_read,
        facilities_upserted,
        authorities_upserted: 0,
        community_orgs_upserted: 0,
        bairro_matches,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_measured_zero,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: 0,
        detail: format!(
            "{facilities_upserted} escolas/creches públicas reais do INEP {ref_year} sincronizadas em {muns_ingested} municípios ({bairro_matches} vinculadas a bairros oficiais IBGE)."
        ),
    })
}



/// Importa arquivo CSV oficial do INEP Censo Escolar (`microdados_ed_basica_*.csv`) — escolas/creches públicas reais.
#[cfg(feature = "sqlite")]
pub fn import_inep_schools_csv(db_path: &Path, csv_path: &Path) -> StoreResult<BatchImportReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    import_inep_schools_csv_db(&db, csv_path)
}

/// Versão dual-SQL de [`import_inep_schools_csv`] operando sobre [`CivicSqlDb`].
pub fn import_inep_schools_csv_db(db: &CivicSqlDb, csv_path: &Path) -> StoreResult<BatchImportReport> {
    let file_hash = sha256_file(csv_path)?;
    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, None)?;
    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_index = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let mut auth_by_mun: HashMap<String, Option<String>> = HashMap::new();
    for m in &targets.list {
        auth_by_mun.insert(
            m.id.clone(),
            find_managing_authority_for_domain_db(db, &m.id, "educacao"),
        );
    }

    let source_label = "INEP/MEC — Censo Escolar (Escolas e Creches Públicas)";
    let now = utc_now_iso();
    let f = File::open(csv_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler CSV INEP {}: {e}", csv_path.display())))?;

    let stream_res = db.in_transaction(|tx| {
        let res = ingest_inep_csv_stream(
            f,
            tx,
            &targets,
            &bairro_index,
            &auth_by_mun,
            INEP_PORTAL_URL,
            &now,
        )?;
        for (tid, &counts) in &res.counts_by_mun {
            record_inep_mun_provenance_db(
                tx,
                tid,
                source_label,
                counts,
                res.ref_year,
                INEP_PORTAL_URL,
                Some(&file_hash),
                &now,
            )?;
        }
        Ok(res)
    })?;

    Ok(BatchImportReport {
        source_code: String::from("inep_censo_escolar"),
        rows_read: stream_res.rows_read,
        rows_imported: stream_res.upserted,
        territories_touched: stream_res.counts_by_mun.len(),
        file_sha256: file_hash,
    })
}


#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::connectors::test_helpers::setup_axis_b_test_db;
    use capiba_store::db::open_connection;
    use capiba_store::territory_repo::upsert_data_provenance;

    #[tokio::test]
    async fn sync_inep_schools_streams_zip_and_matches_official_bairros() {
        let (base, db) = setup_axis_b_test_db("inep");
        let raw_dir = base.join("raw");
        let inep_dir = raw_dir.join("inep");
        std::fs::create_dir_all(&inep_dir).expect("mkdir inep");

        let zip_path = inep_dir.join("microdados_censo_escolar_2024.zip");
        {
            let f = File::create(&zip_path).expect("create zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("dados/microdados_ed_basica_2024.csv", opts)
                .expect("start entry");
            zw.write_all(
                b"NU_ANO_CENSO;SG_UF;CO_MUNICIPIO;CO_ENTIDADE;NO_ENTIDADE;TP_DEPENDENCIA;TP_SITUACAO_FUNCIONAMENTO;DS_ENDERECO;NU_ENDERECO;NO_BAIRRO;CO_CEP;NU_DDD;NU_TELEFONE;TP_LOCALIZACAO;IN_INF_CRE;QT_MAT_BAS\n\
                  2024;PE;2611606;26199101;CMEI CRECHE MUNICIPAL BOA VISTA;3;1;RUA DO HOSPICIO;200;BOA VISTA;50060080;81;33551000;1;1;140\n\
                  2024;SP;3509502;35199202;EE PROF CAMBUI;2;1;AV JULIO DE MESQUITA;50;CAMBUI;13025060;19;32510000;1;0;620\n\
                  2024;PE;2611606;26199303;COLEGIO PRIVADO IGNORADO;4;1;AV BOA VIAGEM;10;BOA VIAGEM;51011000;81;33260000;1;0;800\n\
                  2024;PE;2611606;26199404;ESCOLA PARALISADA;3;2;RUA X;1;CENTRO;50000000;81;00000000;1;0;0\n",
            )
            .expect("write csv");
            zw.finish().expect("finish zip");
        }

        let rep = sync_inep_schools(&db, &raw_dir, None, false)
            .await
            .expect("sync inep");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.records_read, 4);
        assert_eq!(rep.facilities_upserted, 3);
        assert_eq!(rep.bairro_matches, 2);
        assert_eq!(rep.reference_year, Some(2024));

        let conn = open_connection(&db).expect("open");
        let (ft1, tid1): (String, String) = conn
            .query_row(
                "SELECT facility_type, territory_id FROM public_facilities WHERE id = 'fac-inep-26199101'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("cmei");
        assert_eq!(ft1, "daycare");
        assert_eq!(tid1, "br-pe-recife-boa-vista");

        let (ft2, sph2, tid2): (String, String, String) = conn
            .query_row(
                "SELECT facility_type, managing_sphere, territory_id FROM public_facilities WHERE id = 'fac-inep-35199202'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("ee campinas");
        assert_eq!(ft2, "school");
        assert_eq!(sph2, "state");
        assert_eq!(tid2, "br-sp-campinas-ibgeb-3509502001");

        // Município ativo sem escolas no CSV oficial -> measured_zero (jamais entity_omission_verified)
        conn.execute(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-sp-zerada', 'br-sp', 'municipality', 'Cidade Sem Escola CSV', '3599999', '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("ins zerada");
        upsert_data_provenance(
            &conn,
            "br-sp-zerada",
            "B",
            "inep_censo_escolar",
            "INEP",
            "connector_pending",
            None,
            0,
            None,
            None,
            "pending",
            "2026-01-01T00:00:00Z",
        )
        .expect("prov zerada");
        let rep2 = sync_inep_schools(&db, &raw_dir, Some("SP"), false)
            .await
            .expect("sync inep sp");
        assert_eq!(rep2.municipalities_measured_zero, 1);
        assert_eq!(rep2.municipalities_omission_verified, 0);
        let z_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-sp-zerada' AND source_code = 'inep_censo_escolar'",
                [],
                |r| r.get(0),
            )
            .expect("z status");
        assert_eq!(z_status, "measured_zero");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn inep_anti_wald_ingests_paralisadas_extintas_diferenciadas_and_infra_indicators() {
        let (base, db) = setup_axis_b_test_db("inep_anti_wald");
        let raw_dir = base.join("raw");
        let inep_dir = raw_dir.join("inep");
        std::fs::create_dir_all(&inep_dir).expect("mkdir");
        let csv_path = inep_dir.join("microdados_ed_basica_2024.csv");
        std::fs::write(
            &csv_path,
            "NU_ANO_CENSO;CO_MUNICIPIO;CO_ENTIDADE;NO_ENTIDADE;TP_DEPENDENCIA;TP_SITUACAO_FUNCIONAMENTO;TP_LOCALIZACAO;TP_LOCALIZACAO_DIFERENCIADA;IN_AGUA_POTAVEL;IN_ENERGIA_REDE_PUBLICA;IN_ESGOTO_REDE_PUBLICA;IN_INTERNET_ALUNOS;IN_ACESSIBILIDADE_INEXISTENTE;IN_INF_CRE;QT_MAT_BAS;QT_MAT_INF_CRE\n\
             2024;2611606;26001;ESCOLA ATIVA QUILOMBOLA;3;1;2;3;1;1;0;1;0;1;200;45\n\
             2024;2611606;26002;ESCOLA ATIVA URBANA;3;1;1;0;1;1;1;0;1;0;300;0\n\
             2024;2611606;26003;ESCOLA PARALISADA;3;2;1;0;0;0;0;0;1;0;90;0\n\
             2024;2611606;26004;ESCOLA EXTINTA;3;3;2;2;0;0;0;0;1;0;70;0\n",
        )
        .expect("write csv");

        let rep = sync_inep_schools(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync anti-wald");
        assert_eq!(rep.facilities_upserted, 4);

        let conn = open_connection(&db).expect("open");
        let meta_ext: String = conn
            .query_row(
                "SELECT metadata_json FROM public_facilities WHERE id = 'fac-inep-26004'",
                [],
                |r| r.get(0),
            )
            .expect("extinta");
        let ext_v: serde_json::Value = serde_json::from_str(&meta_ext).expect("json");
        assert_eq!(ext_v["operational_status"], "extinta");
        assert_eq!(ext_v["localizacao_diferenciada"], "terra_indigena");

        let get_ind = |key: &str| -> i64 {
            conn.query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = ?1 AND reference_year = 2024",
                [key],
                |r| r.get(0),
            )
            .expect(key)
        };
        assert_eq!(get_ind("inep_escolas_paralisadas_qtd"), 10_000);
        assert_eq!(get_ind("inep_escolas_extintas_qtd"), 10_000);
        assert_eq!(get_ind("inep_escolas_diferenciadas_qtd"), 10_000);
        assert_eq!(get_ind("inep_escolas_agua_potavel_pct"), 1_000_000);
        assert_eq!(get_ind("inep_escolas_esgoto_pct"), 500_000);
        assert_eq!(get_ind("inep_escolas_acessibilidade_pct"), 500_000);
        assert_eq!(get_ind("inep_matriculas_basica"), 5_000_000);
        assert_eq!(get_ind("inep_matriculas_creche_0_3"), 450_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn import_inep_csv_delegates_to_streaming_preserves_inactive_year_and_missing_matriculas() {
        let (base, db_path) = setup_axis_b_test_db("inep_import_delegate");
        let csv_path = base.join("microdados_2025.csv");
        // Linha 1 tem NU_ANO_CENSO vazio; linha 2/3 têm 2025; Recife tem 1 ativa sem QT_MAT_BAS + 1 paralisada;
        // Campinas tem apenas 1 extinta (active_schools == 0 -> measured_zero na proveniência!)
        std::fs::write(
            &csv_path,
            "NU_ANO_CENSO;CO_MUNICIPIO;CO_ENTIDADE;NO_ENTIDADE;TP_DEPENDENCIA;TP_SITUACAO_FUNCIONAMENTO;IN_INF_CRE;QT_MAT_BAS\n\
             ;2611606;26901;ESCOLA ATIVA SEM MAT;3;1;0;\n\
             2025;2611606;26902;ESCOLA PARALISADA;3;2;0;10\n\
             2025;3509502;35901;ESCOLA EXTINTA CAMPINAS;3;3;0;0\n",
        )
        .expect("write csv");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        let rep = import_inep_schools_csv_db(&db, &csv_path).expect("import csv");
        assert_eq!(rep.rows_read, 3);
        assert_eq!(rep.rows_imported, 3);
        assert_eq!(rep.territories_touched, 2);

        let conn = open_connection(&db_path).expect("conn");
        // Paralisada e extinta preservadas com metadata_json completo e NU_ANO_CENSO=2025
        let meta_rec_par: String = conn
            .query_row(
                "SELECT metadata_json FROM public_facilities WHERE id = 'fac-inep-26902'",
                [],
                |r| r.get(0),
            )
            .expect("paralisada");
        let v_par: serde_json::Value = serde_json::from_str(&meta_rec_par).unwrap();
        assert_eq!(v_par["operational_status"], "paralisada");
        assert_eq!(v_par["reference_year"], 2025);

        // Proveniência por município (records_count = active_schools, não total nacional)
        let (rec_st, rec_cnt, rec_yr, rec_tot): (String, i64, Option<i64>, Option<i64>) = conn
            .query_row(
                "SELECT status, records_count, reference_year, source_total_records FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'inep_censo_escolar'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("recife prov");
        assert_eq!(rec_st, "ingested");
        assert_eq!(rec_cnt, 1); // apenas 1 ativa, não 3!
        assert_eq!(rec_yr, Some(2025));
        assert_eq!(rec_tot, Some(2)); // 1 ativa + 1 paralisada

        // Campinas só tem 1 extinta -> active_schools = 0 -> measured_zero
        let (cam_st, cam_cnt, cam_tot): (String, i64, Option<i64>) = conn
            .query_row(
                "SELECT status, records_count, source_total_records FROM territory_data_provenance
                 WHERE territory_id = 'br-sp-campinas' AND source_code = 'inep_censo_escolar'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("campinas prov");
        assert_eq!(cam_st, "measured_zero");
        assert_eq!(cam_cnt, 0);
        assert_eq!(cam_tot, Some(1));

        // Recife tem 1 ativa sem QT_MAT_BAS -> inep_escolas_sem_matricula_qtd == 1, e inep_matriculas_basica não fabricado
        let sem_mat: i64 = conn
            .query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'inep_escolas_sem_matricula_qtd' AND reference_year = 2025",
                [],
                |r| r.get(0),
            )
            .expect("sem_mat");
        assert_eq!(sem_mat, 10_000);
        let mat_opt: Option<i64> = conn
            .query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'inep_matriculas_basica' AND reference_year = 2025",
                [],
                |r| r.get(0),
            )
            .ok();
        assert!(mat_opt.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }
}
