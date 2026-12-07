//! Conector Oficial Multi-Ciclo do TSE (2020, 2022, 2024 e 2026) — Streaming ZIP/CSV,
//! Classificação Temporal Constitucional, Suplentes, Prestação de Contas (Zero-PII) e Importador Batch (Eixo D).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::{Sha256, hex_encode};
use capiba_store::db::Connection;
use capiba_store::env_file::get_env_var;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{append_event_tx, utc_now_iso};
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_db, upsert_data_provenance_with_meta_db,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::neighborhood_match::slugify;
use crate::common::csv::{
    decode_cp1252_line as decode_tse_line, digits_only, is_valid_zip_file,
    parse_csv_line_semicolon as parse_tse_csv_line,
};
use crate::common::hash::{hash_multiple_files, sha256_file as sha256_file_streaming};
use crate::common::http::build_http_client;
use crate::common::provenance::BatchImportReport;
use crate::common::{
    checked_cents_to_x10000, checked_scale_non_negative_x10000, merge_json_objects,
    merge_official_channels_upsert_sql,
};
use crate::connectors::chamber_deputies::{
    CamaraDeputiesReport, ensure_federal_houses_db, sync_camara_deputies_2022_db,
};
use crate::national::orchestrator::find_state_by_uf;

pub const TSE_CDN_CAND_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/consulta_cand";
pub const TSE_CDN_VOTES_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/votacao_candidato_munzona";
pub const TSE_CDN_ACCOUNTS_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/prestacao_contas";
pub const TSE_MIRROR_ENV_VAR: &str = "CAPIBA_TSE_MIRROR_BASE";

/// Constrói URLs candidatas de mirror para um dataset do TSE (`consulta_cand` ou
/// `votacao_candidato_munzona`) a partir de `CAPIBA_TSE_MIRROR_BASE`.
pub fn build_tse_mirror_urls(
    mirror_base: Option<&str>,
    prefix: &str,
    year: i64,
) -> Vec<String> {
    let Some(base) = mirror_base.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let clean = base.trim_end_matches('/');
    vec![
        format!("{clean}/{prefix}_{year}.zip"),
        format!("{clean}/{prefix}/{prefix}_{year}.zip"),
    ]
}

enum MirrorDownloadOutcome {
    Downloaded {
        path: PathBuf,
        sha256: String,
    },
    Failed(String),
}

async fn stream_zip_from_response(
    mut resp: reqwest::Response,
    url: &str,
    part_path: &Path,
    dest_zip: &Path,
) -> StoreResult<MirrorDownloadOutcome> {
    let mut out_file = File::create(part_path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao criar arquivo temporário {}: {e}",
            part_path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;

    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let _ = fs::remove_file(part_path);
        StoreError::BadRequest(format!("Erro durante download streaming de {url}: {e}"))
    })? {
        out_file.write_all(&chunk).map_err(|e| {
            let _ = fs::remove_file(part_path);
            StoreError::BadRequest(format!("Erro de escrita em {}: {e}", part_path.display()))
        })?;
        hasher.update(&chunk);
        total_bytes += chunk.len() as u64;
    }
    out_file.flush().map_err(|e| {
        let _ = fs::remove_file(part_path);
        StoreError::BadRequest(format!(
            "Erro ao finalizar escrita em {}: {e}",
            part_path.display()
        ))
    })?;
    drop(out_file);

    if total_bytes < 22 || !is_valid_zip_file(part_path) {
        let _ = fs::remove_file(part_path);
        return Ok(MirrorDownloadOutcome::Failed(format!(
            "Payload baixado de {url} ({total_bytes} bytes) não é um arquivo ZIP válido do TSE."
        )));
    }

    fs::rename(part_path, dest_zip).map_err(|e| {
        let _ = fs::remove_file(part_path);
        StoreError::BadRequest(format!(
            "Erro ao promover cache atômico {}: {e}",
            dest_zip.display()
        ))
    })?;

    Ok(MirrorDownloadOutcome::Downloaded {
        path: dest_zip.to_path_buf(),
        sha256: hex_encode(&hasher.finalize()),
    })
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseCycleReport {
    pub year: i64,
    pub source_code: String,
    pub cand_url: String,
    pub votes_url: String,
    pub cand_cache_path: Option<String>,
    pub votes_cache_path: Option<String>,
    pub cand_sha256: Option<String>,
    pub votes_sha256: Option<String>,
    pub status: String,
    pub detail: String,
    pub candidates_rows_read: usize,
    pub mandates_upserted: usize,
    pub votes_rows_read: usize,
    pub votes_upserted: usize,
    pub territories_touched: usize,
}



#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseSyncReport {
    pub years_requested: Vec<i64>,
    pub uf_filter: Option<String>,
    pub raw_cache_dir: String,
    pub cycles: Vec<TseCycleReport>,
    pub camara_deputies_2022: Option<CamaraDeputiesReport>,
    pub total_mandates_upserted: usize,
    pub total_votes_upserted: usize,
    pub total_territories_touched: usize,
}

/// Classificação temporal determinística de um mandato eleitoral brasileiro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MandateCycleMeta {
    pub term_start: &'static str,
    pub term_end: &'static str,
    /// Valor compatível com `CHECK (status IN ('active', 'ended', 'suspended'))`.
    pub status: &'static str,
    /// Valor compatível com `CHECK (term_status IN ('in_office', 'elected_transition_2027', 'ended', 'suspended'))`.
    pub term_status: &'static str,
}

pub fn tse_cand_url(year: i64) -> String {
    format!("{TSE_CDN_CAND_BASE}/consulta_cand_{year}.zip")
}

pub fn tse_votes_url(year: i64) -> String {
    format!("{TSE_CDN_VOTES_BASE}/votacao_candidato_munzona_{year}.zip")
}

pub fn tse_accounts_url(year: i64) -> String {
    format!("{TSE_CDN_ACCOUNTS_BASE}/prestacao_de_contas_eleitorais_candidatos_{year}.zip")
}

pub fn provenance_meta_for_year(year: i64) -> (&'static str, &'static str) {
    match year {
        2020 => (
            "tse_eleicoes_2020_municipal",
            "TSE Dados Abertos — Eleições Municipais 2020 (Prefeitos, Vices e Vereadores 2021–2024)",
        ),
        2022 => (
            "tse_eleicoes_2022_est_fed",
            "TSE Dados Abertos — Eleições Gerais 2022 (Presidente, Governadores, Deputados e Senadores 1/3)",
        ),
        2024 => (
            "tse_eleicoes_2024_municipal",
            "TSE Dados Abertos — Eleições Municipais 2024 (Prefeitos, Vices e Vereadores 2025–2028)",
        ),
        2026 => (
            "tse_eleicoes_2026_est_fed",
            "TSE Dados Abertos — Eleições Gerais 2026 (Eleitos Posse 2027–2030 / Senadores 2/3)",
        ),
        _ => (
            "tse_eleicoes_outro_ciclo",
            "TSE Dados Abertos — Ciclo Eleitoral Oficial",
        ),
    }
}

pub fn current_reference_date_ymd() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

/// Classifica datas constitucionais de posse/fim e status temporal (`in_office` |
/// `elected_transition_2027` | `ended`) conforme ciclo eleitoral, cargo e data de referência (`YYYY-MM-DD`).
pub fn classify_mandate_cycle(
    election_year: i64,
    cargo_normalized_upper: &str,
    reference_date_ymd: &str,
) -> MandateCycleMeta {
    let is_senator = cargo_normalized_upper.contains("SENADOR")
        || (cargo_normalized_upper.contains("SUPLENTE")
            && !cargo_normalized_upper.contains("DEPUTADO")
            && !cargo_normalized_upper.contains("VEREADOR"));
    let is_deputy = cargo_normalized_upper.contains("DEPUTADO");

    let (term_start, term_end) = match election_year {
        2020 => ("2021-01-01", "2024-12-31"),
        2022 => {
            if is_senator {
                ("2023-02-01", "2031-01-31")
            } else if is_deputy {
                ("2023-02-01", "2027-01-31")
            } else {
                ("2023-01-01", "2026-12-31")
            }
        }
        2024 => ("2025-01-01", "2028-12-31"),
        2026 => {
            if is_senator {
                ("2027-02-01", "2035-01-31")
            } else if is_deputy {
                ("2027-02-01", "2031-01-31")
            } else {
                ("2027-01-01", "2030-12-31")
            }
        }
        _ => ("2025-01-01", "2028-12-31"),
    };

    if reference_date_ymd < term_start {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "suspended",
            term_status: "elected_transition_2027",
        }
    } else if reference_date_ymd > term_end {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "ended",
            term_status: "ended",
        }
    } else {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "active",
            term_status: "in_office",
        }
    }
}



#[derive(Debug, Clone)]
enum CachedDataset {
    ZipFile {
        path: PathBuf,
        sha256: String,
    },
    CsvFiles {
        paths: Vec<PathBuf>,
        sha256: String,
    },
    Unavailable {
        status: &'static str, // "source_unavailable" | "connector_pending"
        detail: String,
    },
}

/// Procura artefato oficial em cache local (`data/raw/tse/`) ou realiza download streaming atômico.
async fn resolve_or_download_tse_dataset(
    raw_cache_dir: &Path,
    prefix: &str, // "consulta_cand" | "votacao_candidato_munzona"
    year: i64,
    url: &str,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CachedDataset> {
    fs::create_dir_all(raw_cache_dir).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao criar diretório de cache TSE {}: {e}",
            raw_cache_dir.display()
        ))
    })?;

    let national_zip = raw_cache_dir.join(format!("{prefix}_{year}.zip"));
    if is_valid_zip_file(&national_zip) {
        let hash = sha256_file_streaming(&national_zip)?;
        return Ok(CachedDataset::ZipFile {
            path: national_zip,
            sha256: hash,
        });
    }

    // Verifica cache por UF (ZIP ou CSV pré-baixado manualmente pelo operador)
    if let Some(uf) = uf_filter {
        let uf_up = uf.trim().to_uppercase();
        let uf_zip = raw_cache_dir.join(format!("{prefix}_{year}_{uf_up}.zip"));
        if is_valid_zip_file(&uf_zip) {
            let hash = sha256_file_streaming(&uf_zip)?;
            return Ok(CachedDataset::ZipFile {
                path: uf_zip,
                sha256: hash,
            });
        }
        let mut csvs = Vec::new();
        let uf_csv = raw_cache_dir.join(format!("{prefix}_{year}_{uf_up}.csv"));
        if uf_csv.is_file() {
            csvs.push(uf_csv);
        }
        if !matches!(year, 2020 | 2024) {
            let br_csv = raw_cache_dir.join(format!("{prefix}_{year}_BR.csv"));
            if br_csv.is_file() {
                csvs.push(br_csv);
            }
        }
        let brasil_csv = raw_cache_dir.join(format!("{prefix}_{year}_BRASIL.csv"));
        if csvs.is_empty() && brasil_csv.is_file() {
            csvs.push(brasil_csv);
        }
        if !csvs.is_empty() {
            let hash = hash_multiple_files(&csvs)?;
            return Ok(CachedDataset::CsvFiles {
                paths: csvs,
                sha256: hash,
            });
        }
    } else {
        let brasil_csv = raw_cache_dir.join(format!("{prefix}_{year}_BRASIL.csv"));
        if brasil_csv.is_file() {
            let hash = sha256_file_streaming(&brasil_csv)?;
            return Ok(CachedDataset::CsvFiles {
                paths: vec![brasil_csv],
                sha256: hash,
            });
        }
        let mut per_uf_csvs = Vec::new();
        let file_prefix = format!("{prefix}_{year}_");
        if let Ok(entries) = fs::read_dir(raw_cache_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_file()
                    && let Some(name) = p.file_name().and_then(|s| s.to_str())
                    && name.starts_with(&file_prefix)
                    && name.ends_with(".csv")
                    && !name.ends_with("_BRASIL.csv")
                {
                    per_uf_csvs.push(p);
                }
            }
        }
        per_uf_csvs.sort();
        if !per_uf_csvs.is_empty() {
            let hash = hash_multiple_files(&per_uf_csvs)?;
            return Ok(CachedDataset::CsvFiles {
                paths: per_uf_csvs,
                sha256: hash,
            });
        }
    }

    if !online {
        return Ok(CachedDataset::Unavailable {
            status: "connector_pending",
            detail: format!(
                "Modo offline sem cache local em {} (URL oficial: {url}).",
                national_zip.display()
            ),
        });
    }

    // Se havia arquivo corrompido/truncado em disco, remove antes do download streaming
    if national_zip.exists() {
        let _ = fs::remove_file(&national_zip);
    }

    let client = match build_http_client(180) {
        Ok(c) => c,
        Err(e) => {
            return Ok(CachedDataset::Unavailable {
                status: "source_unavailable",
                detail: format!("Falha ao inicializar cliente HTTP TLS para {url}: {e}"),
            });
        }
    };

    let part_path = raw_cache_dir.join(format!("{prefix}_{year}.zip.part"));
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return Ok(CachedDataset::Unavailable {
                status: "source_unavailable",
                detail: format!("Erro de rede/TLS ao consultar {url}: {e}"),
            });
        }
    };

    let http_status = resp.status();
    if http_status.as_u16() == 404 {
        return Ok(CachedDataset::Unavailable {
            status: "source_unavailable",
            detail: format!(
                "HTTP 404 — arquivo oficial TSE ({year}) ainda não publicado em {url}."
            ),
        });
    }
    if http_status.as_u16() == 403 {
        // Fallback para espelho comunitário/institucional quando `CAPIBA_TSE_MIRROR_BASE` estiver definido.
        let mirror_base = get_env_var(TSE_MIRROR_ENV_VAR);
        let mirror_urls = build_tse_mirror_urls(mirror_base.as_deref(), prefix, year);
        let mut mirror_errors: Vec<String> = Vec::new();
        for m_url in &mirror_urls {
            match client.get(m_url).send().await {
                Ok(m_resp) if m_resp.status().is_success() => {
                    match stream_zip_from_response(m_resp, m_url, &part_path, &national_zip).await? {
                        MirrorDownloadOutcome::Downloaded { path, sha256 } => {
                            return Ok(CachedDataset::ZipFile { path, sha256 });
                        }
                        MirrorDownloadOutcome::Failed(msg) => mirror_errors.push(msg),
                    }
                }
                Ok(m_resp) => {
                    mirror_errors.push(format!("{m_url} -> HTTP {}", m_resp.status()));
                }
                Err(e) => {
                    mirror_errors.push(format!("{m_url} -> {e}"));
                }
            }
        }
        let mirror_note = if mirror_errors.is_empty() {
            String::new()
        } else {
            format!(" Fallback {TSE_MIRROR_ENV_VAR} falhou ({}).", mirror_errors.join("; "))
        };
        return Ok(CachedDataset::Unavailable {
            status: "source_unavailable",
            detail: format!(
                "HTTP 403 (Akamai WAF / restrição de acesso em cdn.tse.jus.br) ao consultar {url};{mirror_note} para ingestão local verificada, use `capiba-etl sync-tse-dump` ou salve o ZIP oficial em {}.",
                national_zip.display()
            ),
        });
    }
    if !http_status.is_success() {
        return Ok(CachedDataset::Unavailable {
            status: "source_unavailable",
            detail: format!("CDN oficial TSE respondeu HTTP {http_status} para {url}."),
        });
    }

    match stream_zip_from_response(resp, url, &part_path, &national_zip).await? {
        MirrorDownloadOutcome::Downloaded { path, sha256 } => {
            Ok(CachedDataset::ZipFile { path, sha256 })
        }
        MirrorDownloadOutcome::Failed(detail) => Ok(CachedDataset::Unavailable {
            status: "source_unavailable",
            detail,
        }),
    }
}



/// evitando leitura duplicada de `_BRASIL.csv` + `_{UF}.csv`.
fn select_zip_csv_entries(
    archive: &mut zip::ZipArchive<File>,
    uf_filter: Option<&str>,
    include_br_national: bool,
) -> Vec<String> {
    let mut all_csv: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i)
            && let Ok(name) = file.name().map(|n| n.into_owned())
            && name.to_ascii_lowercase().ends_with(".csv")
            && !name.contains("__MACOSX")
        {
            all_csv.push(name);
        }
    }
    all_csv.sort();

    if let Some(uf) = uf_filter {
        let uf_suffix = format!("_{}.csv", uf.trim().to_ascii_uppercase());
        let br_suffix = "_BR.csv";
        let mut matched: Vec<String> = all_csv
            .iter()
            .filter(|n| {
                let up = n.to_ascii_uppercase();
                up.ends_with(&uf_suffix) || (include_br_national && up.ends_with(br_suffix))
            })
            .cloned()
            .collect();
        if !matched.is_empty() {
            matched.sort();
            return matched;
        }
        // Fallback: lê `_BRASIL.csv` se não houver arquivo separado por UF
        if let Some(br_all) = all_csv
            .iter()
            .find(|n| n.to_ascii_uppercase().ends_with("_BRASIL.CSV"))
        {
            return vec![br_all.clone()];
        }
        return all_csv;
    }

    // Sem filtro de UF: prefere `_BRASIL.csv` (1 arquivo consolidado); se não existir, lê todos por UF
    if let Some(br_all) = all_csv
        .iter()
        .find(|n| n.to_ascii_uppercase().ends_with("_BRASIL.CSV"))
    {
        return vec![br_all.clone()];
    }
    all_csv
}

/// Índice em memória leve para resolver municípios e autoridades existentes sem N+1 queries.
struct TerritoryAuthorityLookup {
    /// `(UF_UPPER, normalize_pt_ascii(name))` -> `territory_id`
    mun_by_norm: HashMap<(String, String), String>,
    /// `(UF_UPPER, slugify(name))` -> `territory_id`
    mun_by_slug: HashMap<(String, String), String>,
    /// `(UF_UPPER, alphanum_compact)` -> `territory_id`
    mun_by_compact: HashMap<(String, String), String>,
    /// Conjunto de todos os `territories.id` existentes (país + estados + municípios)
    known_territories: HashSet<String>,
    /// `territory_id` -> existing `executive_head` authority_unit_id
    exec_head_by_terr: HashMap<String, String>,
    /// `territory_id` -> existing `legislative_house` authority_unit_id
    leg_house_by_terr: HashMap<String, String>,
}

fn compact_alnum(text: &str) -> String {
    normalize_pt_ascii(text)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

impl TerritoryAuthorityLookup {
    fn load_db(db: &impl SqlExec) -> StoreResult<Self> {
        let mut mun_by_norm = HashMap::new();
        let mut mun_by_slug = HashMap::new();
        let mut mun_by_compact = HashMap::new();
        let mut known_territories = HashSet::new();
        let mut state_uf_by_id: HashMap<String, String> = HashMap::new();

        {
            let q_rows = db.query_rows(
                "SELECT id, parent_id, level, name FROM territories WHERE level IN ('country', 'state', 'municipality')",
                &[],
            )?;
            let rows: Vec<(String, Option<String>, String, String)> = q_rows
                .into_iter()
                .map(|r| Ok((r.get_string(0)?, r.get_opt_string(1)?, r.get_string(2)?, r.get_string(3)?)))
                .collect::<StoreResult<Vec<_>>>()?;

            for (id, _pid, level, _name) in &rows {
                known_territories.insert(id.clone());
                if level == "state"
                    && let Some(uf) = id.strip_prefix("br-")
                {
                    state_uf_by_id.insert(id.clone(), uf.to_ascii_uppercase());
                }
            }

            for (id, pid, level, name) in rows {
                if level != "municipality" {
                    continue;
                }
                let uf = pid
                    .as_deref()
                    .and_then(|p| state_uf_by_id.get(p).cloned())
                    .or_else(|| {
                        let rest = id.strip_prefix("br-")?;
                        let code = rest.split('-').next()?;
                        (code.len() == 2).then(|| code.to_ascii_uppercase())
                    });
                let Some(uf) = uf else {
                    continue;
                };
                let norm = normalize_pt_ascii(&name);
                let slug = slugify(&name);
                let comp = compact_alnum(&name);
                mun_by_norm.insert((uf.clone(), norm), id.clone());
                mun_by_slug.insert((uf.clone(), slug), id.clone());
                mun_by_compact.insert((uf, comp), id);
            }
        }

        let mut exec_head_by_terr = HashMap::new();
        let mut leg_house_by_terr = HashMap::new();
        {
            let q_rows = db.query_rows(
                "SELECT at.territory_id, au.id, au.unit_kind
                 FROM authority_territories at
                 JOIN authority_units au ON au.id = at.authority_unit_id
                 WHERE au.unit_kind IN ('executive_head', 'legislative_house')
                 ORDER BY at.coverage_role ASC, au.id ASC",
                &[],
            )?;
            for r in q_rows {
                let tid = r.get_string(0)?;
                let uid = r.get_string(1)?;
                let kind = r.get_string(2)?;
                match kind.as_str() {
                    "executive_head" => {
                        exec_head_by_terr.entry(tid).or_insert(uid);
                    }
                    "legislative_house" => {
                        leg_house_by_terr.entry(tid).or_insert(uid);
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            mun_by_norm,
            mun_by_slug,
            mun_by_compact,
            known_territories,
            exec_head_by_terr,
            leg_house_by_terr,
        })
    }

    fn resolve_municipality(&self, uf_upper: &str, raw_name: &str) -> Option<&String> {
        let norm = normalize_pt_ascii(raw_name);
        if let Some(id) = self.mun_by_norm.get(&(uf_upper.to_owned(), norm)) {
            return Some(id);
        }
        let slug = slugify(raw_name);
        if let Some(id) = self.mun_by_slug.get(&(uf_upper.to_owned(), slug)) {
            return Some(id);
        }
        let comp = compact_alnum(raw_name);
        self.mun_by_compact.get(&(uf_upper.to_owned(), comp))
    }

    fn ensure_exec_head_db(
        &mut self,
        tx: &impl SqlExec,
        terr_id: &str,
        fallback_id: String,
        fallback_name: &str,
        scope_level: &str,
        now: &str,
    ) -> StoreResult<String> {
        if let Some(existing) = self.exec_head_by_terr.get(terr_id) {
            return Ok(existing.clone());
        }
        tx.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES (?1, NULL, ?2, 'executive', 'executive_head', ?3, 1, 15, '{}', 1, ?4)
             ON CONFLICT DO NOTHING",
            &[
                SqlParam::from(&fallback_id),
                SqlParam::from(fallback_name),
                SqlParam::from(scope_level),
                SqlParam::from(now),
            ],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, ?2, 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(&fallback_id), SqlParam::from(terr_id)],
        )?;
        self.exec_head_by_terr
            .insert(terr_id.to_owned(), fallback_id.clone());
        Ok(fallback_id)
    }

    fn ensure_leg_house_db(
        &mut self,
        tx: &impl SqlExec,
        terr_id: &str,
        fallback_id: String,
        fallback_name: &str,
        scope_level: &str,
        now: &str,
    ) -> StoreResult<String> {
        if let Some(existing) = self.leg_house_by_terr.get(terr_id) {
            return Ok(existing.clone());
        }
        tx.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES (?1, NULL, ?2, 'legislative', 'legislative_house', ?3, 1, 15, '{}', 1, ?4)
             ON CONFLICT DO NOTHING",
            &[
                SqlParam::from(&fallback_id),
                SqlParam::from(fallback_name),
                SqlParam::from(scope_level),
                SqlParam::from(now),
            ],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, ?2, 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(&fallback_id), SqlParam::from(terr_id)],
        )?;
        self.leg_house_by_terr
            .insert(terr_id.to_owned(), fallback_id.clone());
        Ok(fallback_id)
    }
}



fn clean_tse_field(raw: Option<&String>) -> &str {
    match raw {
        Some(s) => {
            let t = s.trim();
            if t.eq_ignore_ascii_case("#NULO#") || t.eq_ignore_ascii_case("#NE#") {
                ""
            } else {
                t
            }
        }
        None => "",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateStanding {
    Elected,
    Suplente,
}

#[cfg(test)]
fn is_elected_status(raw_sit: &str) -> bool {
    let sit = normalize_pt_ascii(raw_sit).to_ascii_uppercase();
    sit.contains("ELEITO")
        && !sit.contains("NAO ELEITO")
        && !sit.contains("SUPLENTE")
}

fn classify_candidate_standing(raw_sit: &str, cargo_up: &str) -> Option<CandidateStanding> {
    let sit = normalize_pt_ascii(raw_sit).to_ascii_uppercase();
    if cargo_up.contains("SUPLENTE") {
        // 1º / 2º Suplente de Senador: no TSE vêm com DS_CARGO = "1º SUPLENTE" e DS_SIT_TOT_TURNO = "ELEITO".
        return (sit.contains("ELEITO") && !sit.contains("NAO ELEITO"))
            .then_some(CandidateStanding::Suplente);
    }
    if sit.contains("NAO ELEITO") {
        return None;
    }
    if sit.contains("SUPLENTE") {
        return Some(CandidateStanding::Suplente);
    }
    if sit.contains("ELEITO") {
        return Some(CandidateStanding::Elected);
    }
    None
}

#[derive(Debug, Default)]
pub struct CandidatesStreamStats {
    pub rows_read: usize,
    pub mandates_upserted: usize,
    pub territory_counts: HashMap<String, usize>,
}

/// Faz leitura streaming linha-a-linha de um CSV oficial `consulta_cand_{ANO}` e faz upsert
/// em `mandates` (e `authority_units` para gabinetes parlamentares).
#[allow(clippy::too_many_arguments)]
pub fn ingest_tse_candidates_stream<R: BufRead>(
    tx: &Connection,
    reader: &mut R,
    default_year: i64,
    uf_filter: Option<&str>,
    source_url: &str,
    reference_date_ymd: &str,
    now_iso: &str,
) -> StoreResult<CandidatesStreamStats> {
    ingest_tse_candidates_stream_db(
        &SqliteConnRef(tx),
        reader,
        default_year,
        uf_filter,
        source_url,
        reference_date_ymd,
        now_iso,
    )
}

/// Versão dual-SQL de [`ingest_tse_candidates_stream`] operando sobre [`SqlExec`].
#[allow(clippy::too_many_arguments)]
pub fn ingest_tse_candidates_stream_db<R: BufRead>(
    tx: &impl SqlExec,
    reader: &mut R,
    default_year: i64,
    uf_filter: Option<&str>,
    source_url: &str,
    reference_date_ymd: &str,
    now_iso: &str,
) -> StoreResult<CandidatesStreamStats> {
    let mut lookup = TerritoryAuthorityLookup::load_db(tx)?;
    ensure_federal_houses_db(tx, now_iso)?;

    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV consulta_cand: {e}"))
    })?;
    if header_bytes == 0 {
        return Ok(CandidatesStreamStats::default());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let col = |name: &str| -> StoreResult<usize> {
        headers
            .get(name)
            .copied()
            .ok_or_else(|| StoreError::BadRequest(format!("Coluna TSE consulta_cand ausente: {name}")))
    };

    let i_ano = headers.get("ANO_ELEICAO").copied();
    let i_uf = col("SG_UF")?;
    let i_ue = col("NM_UE")?;
    let i_cargo = col("DS_CARGO")?;
    let i_sq = col("SQ_CANDIDATO")?;
    let i_urna = headers.get("NM_URNA_CANDIDATO").copied();
    let i_nome_civil = headers.get("NM_CANDIDATO").copied();
    let i_partido = col("SG_PARTIDO")?;
    let i_sit = col("DS_SIT_TOT_TURNO")?;

    if i_urna.is_none() && i_nome_civil.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Colunas NM_URNA_CANDIDATO e NM_CANDIDATO ausentes no CSV TSE.",
        )));
    }

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let mut stats = CandidatesStreamStats::default();

    let channels_merge_sql =
        merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
    let upsert_office_sql = format!(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, escalation_target_id, sla_days,
            official_channels_json, active, created_at
         ) VALUES (?1, ?2, ?3, 'legislative', 'parliamentary_office', ?4, 1, ?2, 15, ?5, 1, ?6)
         ON CONFLICT(id) DO UPDATE SET
            parent_unit_id = excluded.parent_unit_id,
            name = excluded.name,
            scope_level = excluded.scope_level,
            official_channels_json = {channels_merge_sql},
            active = 1"
    );
    let link_terr_sql = "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
         VALUES (?1, ?2, 'primary')
         ON CONFLICT DO NOTHING";
    let upsert_mandate_sql = "INSERT INTO mandates (
            id, authority_unit_id, legislative_house_id, holder_name,
            role_title, tse_candidate_sq, party_acronym, term_start,
            term_end, status, election_year, term_status, public_source_url, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET
            authority_unit_id = excluded.authority_unit_id,
            legislative_house_id = excluded.legislative_house_id,
            holder_name = excluded.holder_name,
            role_title = excluded.role_title,
            tse_candidate_sq = excluded.tse_candidate_sq,
            party_acronym = excluded.party_acronym,
            term_start = excluded.term_start,
            term_end = excluded.term_end,
            status = excluded.status,
            election_year = excluded.election_year,
            term_status = excluded.term_status,
            public_source_url = excluded.public_source_url";

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler linha CSV consulta_cand: {e}"))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        stats.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let sit_raw = clean_tse_field(fields.get(i_sit));
        let cargo_raw = clean_tse_field(fields.get(i_cargo));
        let cargo_up = normalize_pt_ascii(cargo_raw).to_ascii_uppercase();
        let Some(standing) = classify_candidate_standing(sit_raw, &cargo_up) else {
            continue;
        };
        let is_suplente = standing == CandidateStanding::Suplente;

        let year = i_ano
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(default_year);
        let uf_raw = clean_tse_field(fields.get(i_uf)).to_ascii_uppercase();
        let ue_raw = clean_tse_field(fields.get(i_ue));
        let sq = clean_tse_field(fields.get(i_sq));
        let urna = i_urna.map(|i| clean_tse_field(fields.get(i))).unwrap_or("");
        let civil = i_nome_civil
            .map(|i| clean_tse_field(fields.get(i)))
            .unwrap_or("");
        let holder_name = if !urna.is_empty() { urna } else { civil };
        let partido = clean_tse_field(fields.get(i_partido));

        if sq.is_empty() || holder_name.is_empty() || cargo_up.is_empty() {
            continue;
        }

        let is_president_role =
            cargo_up.contains("VICE-PRESIDENTE") || cargo_up.contains("VICE PRESIDENTE") || cargo_up == "PRESIDENTE";

        if let Some(ref target_uf) = uf_filter_up
            && !is_president_role
            && uf_raw != *target_uf
        {
            continue;
        }

        let cycle = classify_mandate_cycle(year, &cargo_up, reference_date_ymd);
        let standing_str = if is_suplente { "suplente" } else { "elected" };

        let (terr_id, unit_id, house_opt, role_title) = if cargo_up.contains("VICE-PRESIDENTE")
            || cargo_up.contains("VICE PRESIDENTE")
        {
            if !lookup.known_territories.contains("br") {
                continue;
            }
            (
                String::from("br"),
                String::from("presidencia-br"),
                None,
                String::from("Vice-Presidente da República"),
            )
        } else if cargo_up == "PRESIDENTE" {
            if !lookup.known_territories.contains("br") {
                continue;
            }
            (
                String::from("br"),
                String::from("presidencia-br"),
                None,
                String::from("Presidente da República"),
            )
        } else if cargo_up.contains("VICE-GOVERNADOR") || cargo_up.contains("VICE GOVERNADOR") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gov_id = lookup.ensure_exec_head_db(
                tx,
                &state_tid,
                format!("governo-{}", st.uf.to_ascii_lowercase()),
                &format!("Governo do Estado — {}", st.name),
                "state",
                now_iso,
            )?;
            (state_tid, gov_id, None, String::from("Vice-Governador(a) do Estado"))
        } else if cargo_up.contains("GOVERNADOR") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gov_id = lookup.ensure_exec_head_db(
                tx,
                &state_tid,
                format!("governo-{}", st.uf.to_ascii_lowercase()),
                &format!("Governo do Estado — {}", st.name),
                "state",
                now_iso,
            )?;
            let role = if st.uf == "DF" {
                "Governador(a) do Distrito Federal"
            } else {
                "Governador(a) do Estado"
            };
            (state_tid, gov_id, None, String::from(role))
        } else if cargo_up.contains("SENADOR")
            || (cargo_up.contains("SUPLENTE")
                && !cargo_up.contains("DEPUTADO")
                && !cargo_up.contains("VEREADOR"))
        {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gid = format!("gab-tse-{year}-{sq}");
            let channels = json!({
                "tse_sq_candidato": sq,
                "nome_civil": (!civil.is_empty()).then_some(civil),
                "ciclo_tse": year,
                "term_status": cycle.term_status,
                "candidate_standing": standing_str,
            })
            .to_string();
            let role = if cargo_up.contains("1O") || cargo_up.contains("1 ") {
                "1º Suplente de Senador(a)"
            } else if cargo_up.contains("2O") || cargo_up.contains("2 ") {
                "2º Suplente de Senador(a)"
            } else if is_suplente {
                "Suplente de Senador(a)"
            } else {
                "Senador(a) da República"
            };
            let office_prefix = if is_suplente { "Suplente Sen." } else { "Sen." };
            tx.execute(
                &upsert_office_sql,
                &[
                    SqlParam::from(&gid),
                    SqlParam::from("senado-br"),
                    SqlParam::from(format!("Gabinete {office_prefix} {holder_name} ({partido}/{})", st.uf)),
                    SqlParam::from("federal"),
                    SqlParam::from(&channels),
                    SqlParam::from(now_iso),
                ],
            )?;
            tx.execute(
                link_terr_sql,
                &[SqlParam::from(&gid), SqlParam::from(&state_tid)],
            )?;
            (
                state_tid,
                gid,
                Some(String::from("senado-br")),
                String::from(role),
            )
        } else if cargo_up.contains("DEPUTADO FEDERAL") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gid = format!("gab-tse-{year}-{sq}");
            let channels = json!({
                "tse_sq_candidato": sq,
                "nome_civil": (!civil.is_empty()).then_some(civil),
                "ciclo_tse": year,
                "term_status": cycle.term_status,
                "candidate_standing": standing_str,
            })
            .to_string();
            let role = if is_suplente {
                "Suplente de Deputado(a) Federal"
            } else {
                "Deputado(a) Federal"
            };
            tx.execute(
                &upsert_office_sql,
                &[
                    SqlParam::from(&gid),
                    SqlParam::from("camara-deputados-br"),
                    SqlParam::from(format!(
                        "Gabinete Dep. Fed. {holder_name} ({partido}/{})",
                        st.uf
                    )),
                    SqlParam::from("federal"),
                    SqlParam::from(&channels),
                    SqlParam::from(now_iso),
                ],
            )?;
            tx.execute(
                link_terr_sql,
                &[SqlParam::from(&gid), SqlParam::from(&state_tid)],
            )?;
            (
                state_tid,
                gid,
                Some(String::from("camara-deputados-br")),
                String::from(role),
            )
        } else if cargo_up.contains("DEPUTADO ESTADUAL") || cargo_up.contains("DEPUTADO DISTRITAL")
        {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let house_id = lookup.ensure_leg_house_db(
                tx,
                &state_tid,
                format!("legislativo-{}", st.uf.to_ascii_lowercase()),
                &format!("Assembleia Legislativa — {} ({})", st.leg_house, st.uf),
                "state",
                now_iso,
            )?;
            let gid = format!("gab-tse-{year}-{sq}");
            let channels = json!({
                "tse_sq_candidato": sq,
                "nome_civil": (!civil.is_empty()).then_some(civil),
                "ciclo_tse": year,
                "term_status": cycle.term_status,
                "candidate_standing": standing_str,
            })
            .to_string();
            let base_role = if cargo_up.contains("DISTRITAL") {
                "Deputado(a) Distrital"
            } else {
                "Deputado(a) Estadual"
            };
            let role = if is_suplente {
                format!("Suplente de {base_role}")
            } else {
                String::from(base_role)
            };
            tx.execute(
                &upsert_office_sql,
                &[
                    SqlParam::from(&gid),
                    SqlParam::from(&house_id),
                    SqlParam::from(format!(
                        "Gabinete Dep. Est. {holder_name} ({partido}/{})",
                        st.uf
                    )),
                    SqlParam::from("state"),
                    SqlParam::from(&channels),
                    SqlParam::from(now_iso),
                ],
            )?;
            tx.execute(
                link_terr_sql,
                &[SqlParam::from(&gid), SqlParam::from(&state_tid)],
            )?;
            (state_tid, gid, Some(house_id), role)
        } else if cargo_up.contains("VICE-PREFEITO") || cargo_up.contains("VICE PREFEITO") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let pref_id = lookup.ensure_exec_head_db(
                tx,
                &mun_tid,
                format!("prefeitura-{uf_low}-{slug}"),
                &format!("Prefeitura Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            (mun_tid, pref_id, None, String::from("Vice-Prefeito(a) Municipal"))
        } else if cargo_up.contains("PREFEITO") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let pref_id = lookup.ensure_exec_head_db(
                tx,
                &mun_tid,
                format!("prefeitura-{uf_low}-{slug}"),
                &format!("Prefeitura Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            (mun_tid, pref_id, None, String::from("Prefeito(a) Municipal"))
        } else if cargo_up.contains("VEREADOR") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let camara_id = lookup.ensure_leg_house_db(
                tx,
                &mun_tid,
                format!("camara-{uf_low}-{slug}"),
                &format!("Câmara Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            let gid = format!("gab-tse-{year}-{sq}");
            let channels = json!({
                "tse_sq_candidato": sq,
                "nome_civil": (!civil.is_empty()).then_some(civil),
                "ciclo_tse": year,
                "term_status": cycle.term_status,
                "candidate_standing": standing_str,
            })
            .to_string();
            let role = if is_suplente {
                "Suplente de Vereador(a) — Câmara Municipal"
            } else {
                "Vereador(a) — Câmara Municipal"
            };
            tx.execute(
                &upsert_office_sql,
                &[
                    SqlParam::from(&gid),
                    SqlParam::from(&camara_id),
                    SqlParam::from(format!("Gabinete Ver. {holder_name} ({partido}/{uf_raw})")),
                    SqlParam::from("municipal"),
                    SqlParam::from(&channels),
                    SqlParam::from(now_iso),
                ],
            )?;
            tx.execute(
                link_terr_sql,
                &[SqlParam::from(&gid), SqlParam::from(&mun_tid)],
            )?;
            (
                mun_tid,
                gid,
                Some(camara_id),
                String::from(role),
            )
        } else {
            continue;
        };

        let mandate_id = format!("mand-tse-{year}-{sq}");
        let party_opt = (!partido.is_empty()).then_some(partido);

        tx.execute(
            upsert_mandate_sql,
            &[
                SqlParam::from(&mandate_id),
                SqlParam::from(&unit_id),
                SqlParam::from(house_opt),
                SqlParam::from(holder_name),
                SqlParam::from(role_title),
                SqlParam::from(sq),
                SqlParam::from(party_opt),
                SqlParam::from(cycle.term_start),
                SqlParam::from(cycle.term_end),
                SqlParam::from(cycle.status),
                SqlParam::from(year),
                SqlParam::from(cycle.term_status),
                SqlParam::from(source_url),
                SqlParam::from(now_iso),
            ],
        )?;

        stats.mandates_upserted += 1;
        *stats.territory_counts.entry(terr_id).or_insert(0) += 1;
    }

    Ok(stats)
}

#[derive(Debug, Default)]
pub struct VotesStreamStats {
    pub rows_read: usize,
    pub votes_upserted: usize,
    pub territory_counts: HashMap<String, usize>,
}

/// Faz leitura streaming de `votacao_candidato_munzona_{ANO}`, agrega zonas eleitorais
/// por `(mandate_id, territory_id)` mantendo o turno final (`MAX(NR_TURNO)`) e persiste em
/// `mandate_territory_votes`.
pub fn ingest_tse_votes_stream<R: BufRead>(
    tx: &Connection,
    reader: &mut R,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<VotesStreamStats> {
    ingest_tse_votes_stream_db(&SqliteConnRef(tx), reader, year, uf_filter)
}

/// Versão dual-SQL de [`ingest_tse_votes_stream`] operando sobre [`SqlExec`].
pub fn ingest_tse_votes_stream_db<R: BufRead>(
    tx: &impl SqlExec,
    reader: &mut R,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<VotesStreamStats> {
    // Carrega índice `SQ_CANDIDATO -> mandate_id` apenas dos mandatos eleitos deste ciclo
    let mut mandate_by_sq: HashMap<String, String> = HashMap::new();
    {
        let prefix_pattern = format!("mand-tse-{year}-%");
        let rows = tx.query_rows(
            "SELECT tse_candidate_sq, id
             FROM mandates
             WHERE tse_candidate_sq IS NOT NULL
               AND (election_year = ?1 OR id LIKE ?2)",
            &[SqlParam::from(year), SqlParam::from(prefix_pattern)],
        )?;
        for r in rows {
            if let (Ok(sq), Ok(mid)) = (r.get_string(0), r.get_string(1)) {
                mandate_by_sq.insert(sq, mid);
            }
        }
    }

    if mandate_by_sq.is_empty() {
        return Ok(VotesStreamStats::default());
    }

    let lookup = TerritoryAuthorityLookup::load_db(tx)?;
    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV votacao_candidato_munzona: {e}"))
    })?;
    if header_bytes == 0 {
        return Ok(VotesStreamStats::default());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let col = |name: &str| -> StoreResult<usize> {
        headers.get(name).copied().ok_or_else(|| {
            StoreError::BadRequest(format!(
                "Coluna TSE votacao_candidato_munzona ausente: {name}"
            ))
        })
    };

    let i_uf = col("SG_UF")?;
    let i_mun = col("NM_MUNICIPIO")?;
    let i_sq = col("SQ_CANDIDATO")?;
    let i_turno = headers.get("NR_TURNO").copied();
    let i_cargo = headers
        .get("CD_CARGO")
        .or_else(|| headers.get("DS_CARGO"))
        .copied();
    let i_votes = headers
        .get("QT_VOTOS_NOMINAIS_VALIDOS")
        .or_else(|| headers.get("QT_VOTOS_NOMINAIS"))
        .copied()
        .ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "Coluna QT_VOTOS_NOMINAIS_VALIDOS / QT_VOTOS_NOMINAIS ausente no CSV TSE.",
            ))
        })?;

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let mut stats = VotesStreamStats::default();

    // `(mandate_id, territory_id, nr_turno)` -> `(votes_sum, role_key)`
    let mut cand_votes: HashMap<(String, String, i64), (i64, String)> = HashMap::new();
    // `(territory_id, role_key, nr_turno)` -> total nominal valid votes across all candidates
    let mut role_totals: HashMap<(String, String, i64), i64> = HashMap::new();

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler linha CSV votacao_candidato_munzona: {e}"))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        stats.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let uf_raw = clean_tse_field(fields.get(i_uf)).to_ascii_uppercase();
        if let Some(ref target_uf) = uf_filter_up
            && uf_raw != *target_uf
        {
            continue;
        }
        let votes: i64 = clean_tse_field(fields.get(i_votes)).parse().unwrap_or(0);
        if votes <= 0 {
            continue;
        }
        let mun_name = clean_tse_field(fields.get(i_mun));
        let Some(terr_id) = lookup.resolve_municipality(&uf_raw, mun_name) else {
            continue;
        };
        let turno: i64 = i_turno
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(1);
        let role_key = i_cargo
            .map(|i| clean_tse_field(fields.get(i)).to_owned())
            .unwrap_or_else(|| String::from("0"));

        *role_totals
            .entry((terr_id.clone(), role_key.clone(), turno))
            .or_insert(0) += votes;

        let sq = clean_tse_field(fields.get(i_sq));
        let Some(mandate_id) = mandate_by_sq.get(sq) else {
            continue;
        };

        let entry = cand_votes
            .entry((mandate_id.clone(), terr_id.clone(), turno))
            .or_insert_with(|| (0, role_key));
        entry.0 += votes;
    }

    // Deduplica 1º vs 2º turno: mantém o maior `nr_turno` para cada `(mandate_id, territory_id)`
    let mut best_by_pair: HashMap<(String, String), (i64, i64, String)> = HashMap::new();
    for ((mandate_id, terr_id, turno), (votes, role_key)) in cand_votes {
        let key = (mandate_id, terr_id);
        match best_by_pair.get(&key) {
            Some(&(prev_turno, _, _)) if prev_turno > turno => {}
            _ => {
                best_by_pair.insert(key, (turno, votes, role_key));
            }
        }
    }

    let source_name = format!("TSE Dados Abertos — Votação Nominal Município/Zona {year}");
    for ((mandate_id, terr_id), (turno, votes, role_key)) in best_by_pair {
        let share_ppm: i64 = role_totals
            .get(&(terr_id.clone(), role_key, turno))
            .copied()
            .filter(|&tot| tot > 0)
            .map(|tot| crate::common::share_to_ppm((votes as f64) / (tot as f64)))
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO mandate_territory_votes (
                mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(mandate_id, territory_id, election_year) DO UPDATE SET
                nominal_votes = excluded.nominal_votes,
                vote_share_ppm = excluded.vote_share_ppm,
                source_name = excluded.source_name",
            &[
                SqlParam::from(&mandate_id),
                SqlParam::from(&terr_id),
                SqlParam::from(year),
                SqlParam::from(votes),
                SqlParam::from(share_ppm),
                SqlParam::from(&source_name),
            ],
        )?;
        stats.votes_upserted += 1;
        *stats.territory_counts.entry(terr_id).or_insert(0) += 1;
    }

    Ok(stats)
}

fn collect_unavailable_provenance_targets_db(
    tx: &impl SqlExec,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<Vec<String>> {
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let uf_low = uf_filter.map(|s| s.trim().to_ascii_lowercase());

    if !matches!(year, 2020 | 2024) {
        // Ciclos estaduais/federais: país + estados filtrados
        if uf_low.is_none() {
            let has_br = tx
                .query_opt("SELECT EXISTS(SELECT 1 FROM territories WHERE id = 'br')", &[])?
                .and_then(|r| r.get_bool(0).ok())
                .unwrap_or(false);
            if has_br {
                targets.insert(String::from("br"));
            }
        }
        for r in tx.query_rows("SELECT id FROM territories WHERE level = 'state'", &[])? {
            let id = r.get_string(0)?;
            if let Some(ref u) = uf_low
                && id != format!("br-{u}")
            {
                continue;
            }
            targets.insert(id);
        }
    }

    // Municípios já ativos (com proveniência registrada no banco)
    for r in tx.query_rows(
        "SELECT DISTINCT t.id, t.parent_id
         FROM territories t
         JOIN territory_data_provenance p ON p.territory_id = t.id
         WHERE t.level = 'municipality'",
        &[],
    )? {
        let id = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        if let Some(ref u) = uf_low
            && pid.as_deref() != Some(format!("br-{u}").as_str())
        {
            continue;
        }
        targets.insert(id);
    }

    Ok(targets.into_iter().collect())
}

pub async fn sync_tse_cycles(
    db_path: &Path,
    raw_cache_dir: &Path,
    years: &[i64],
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<TseSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_tse_cycles_db(&db, raw_cache_dir, years, uf_filter, online).await
}

/// Versão dual-SQL de [`sync_tse_cycles`] operando sobre [`CivicSqlDb`].
pub async fn sync_tse_cycles_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    years: &[i64],
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<TseSyncReport> {
    let normalized_uf = uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let requested_years: Vec<i64> = if years.is_empty() {
        vec![2020, 2022, 2024, 2026]
    } else {
        years.to_vec()
    };

    let ref_date = current_reference_date_ymd();
    let mut cycle_reports = Vec::with_capacity(requested_years.len());
    let mut total_mandates = 0_usize;
    let mut total_votes = 0_usize;
    let mut all_touched: HashSet<String> = HashSet::new();

    db.init_schema()?;

    for &year in &requested_years {
        let (source_code, source_label) = provenance_meta_for_year(year);
        let cand_url = tse_cand_url(year);
        let votes_url = tse_votes_url(year);

        let cand_dataset = resolve_or_download_tse_dataset(
            raw_cache_dir,
            "consulta_cand",
            year,
            &cand_url,
            normalized_uf.as_deref(),
            online,
        )
        .await?;

        let now = utc_now_iso();

        match cand_dataset {
            CachedDataset::Unavailable { status, detail } => {
                let touched_len = db.in_transaction(|tx| {
                    let targets = collect_unavailable_provenance_targets_db(
                        tx,
                        year,
                        normalized_uf.as_deref(),
                    )?;
                    for tid in &targets {
                        upsert_data_provenance_db(
                            tx,
                            tid,
                            "D",
                            source_code,
                            source_label,
                            status,
                            Some(year),
                            0,
                            Some(&cand_url),
                            None,
                            &detail,
                            &now,
                        )?;
                    }
                    Ok(targets.len())
                })?;

                cycle_reports.push(TseCycleReport {
                    year,
                    source_code: String::from(source_code),
                    cand_url,
                    votes_url,
                    cand_cache_path: None,
                    votes_cache_path: None,
                    cand_sha256: None,
                    votes_sha256: None,
                    status: String::from(status),
                    detail,
                    candidates_rows_read: 0,
                    mandates_upserted: 0,
                    votes_rows_read: 0,
                    votes_upserted: 0,
                    territories_touched: touched_len,
                });
            }
            CachedDataset::ZipFile {
                path: cand_path,
                sha256: cand_hash,
            } => {
                let cand_stats = db.in_transaction(|tx| {
                    let mut cand_stats = CandidatesStreamStats::default();
                    let zip_file = File::open(&cand_path).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "Erro ao abrir ZIP TSE {}: {e}",
                            cand_path.display()
                        ))
                    })?;
                    let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "ZIP TSE inválido {}: {e}",
                            cand_path.display()
                        ))
                    })?;
                    let entries =
                        select_zip_csv_entries(&mut archive, normalized_uf.as_deref(), !matches!(year, 2020 | 2024));
                    for entry_name in entries {
                        let entry = archive.by_name(&entry_name).map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao ler entrada {entry_name} em {}: {e}",
                                cand_path.display()
                            ))
                        })?;
                        let mut reader = BufReader::with_capacity(64 * 1024, entry);
                        let part = ingest_tse_candidates_stream_db(
                            tx,
                            &mut reader,
                            year,
                            normalized_uf.as_deref(),
                            &cand_url,
                            &ref_date,
                            &now,
                        )?;
                        cand_stats.rows_read += part.rows_read;
                        cand_stats.mandates_upserted += part.mandates_upserted;
                        for (tid, c) in part.territory_counts {
                            *cand_stats.territory_counts.entry(tid).or_insert(0) += c;
                        }
                    }
                    Ok(cand_stats)
                })?;

                // Agora tenta ingerir votação nominal por município/zona (se disponível em cache ou online)
                let votes_dataset = resolve_or_download_tse_dataset(
                    raw_cache_dir,
                    "votacao_candidato_munzona",
                    year,
                    &votes_url,
                    normalized_uf.as_deref(),
                    online,
                )
                .await?;

                let (votes_cache_path, votes_hash, votes_stats, votes_note) =
                    ingest_votes_dataset_db(
                        db,
                        votes_dataset,
                        year,
                        normalized_uf.as_deref(),
                    )?;

                let touched_len = db.in_transaction(|tx| {
                    let mut touched_counts = cand_stats.territory_counts.clone();
                    for (tid, c) in &votes_stats.territory_counts {
                        *touched_counts.entry(tid.clone()).or_insert(0) += *c;
                    }
                    for (tid, rec_cnt) in &touched_counts {
                        all_touched.insert(tid.clone());
                        upsert_data_provenance_db(
                            tx,
                            tid,
                            "D",
                            source_code,
                            source_label,
                            "ingested",
                            Some(year),
                            *rec_cnt as i64,
                            Some(&cand_url),
                            Some(&cand_hash),
                            &format!(
                                "Ciclo TSE {year} ingerido: {} mandatos eleitos, {} votos municipais/zona. {votes_note}",
                                cand_stats.mandates_upserted, votes_stats.votes_upserted
                            ),
                            &now,
                        )?;
                    }
                    Ok(touched_counts.len())
                })?;

                total_mandates += cand_stats.mandates_upserted;
                total_votes += votes_stats.votes_upserted;
                cycle_reports.push(TseCycleReport {
                    year,
                    source_code: String::from(source_code),
                    cand_url,
                    votes_url,
                    cand_cache_path: Some(cand_path.display().to_string()),
                    votes_cache_path,
                    cand_sha256: Some(cand_hash),
                    votes_sha256: votes_hash,
                    status: String::from("ingested"),
                    detail: format!(
                        "{} mandatos eleitos e {} registros de votação municipal ingeridos (ciclo {year}). {votes_note}",
                        cand_stats.mandates_upserted, votes_stats.votes_upserted
                    ),
                    candidates_rows_read: cand_stats.rows_read,
                    mandates_upserted: cand_stats.mandates_upserted,
                    votes_rows_read: votes_stats.rows_read,
                    votes_upserted: votes_stats.votes_upserted,
                    territories_touched: touched_len,
                });
            }
            CachedDataset::CsvFiles {
                paths: cand_paths,
                sha256: cand_hash,
            } => {
                let cand_stats = db.in_transaction(|tx| {
                    let mut cand_stats = CandidatesStreamStats::default();
                    for csv_path in &cand_paths {
                        let f = File::open(csv_path).map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao abrir CSV TSE {}: {e}",
                                csv_path.display()
                            ))
                        })?;
                        let mut reader = BufReader::with_capacity(64 * 1024, f);
                        let part = ingest_tse_candidates_stream_db(
                            tx,
                            &mut reader,
                            year,
                            normalized_uf.as_deref(),
                            &cand_url,
                            &ref_date,
                            &now,
                        )?;
                        cand_stats.rows_read += part.rows_read;
                        cand_stats.mandates_upserted += part.mandates_upserted;
                        for (tid, c) in part.territory_counts {
                            *cand_stats.territory_counts.entry(tid).or_insert(0) += c;
                        }
                    }
                    Ok(cand_stats)
                })?;

                let votes_dataset = resolve_or_download_tse_dataset(
                    raw_cache_dir,
                    "votacao_candidato_munzona",
                    year,
                    &votes_url,
                    normalized_uf.as_deref(),
                    online,
                )
                .await?;

                let (votes_cache_path, votes_hash, votes_stats, votes_note) =
                    ingest_votes_dataset_db(
                        db,
                        votes_dataset,
                        year,
                        normalized_uf.as_deref(),
                    )?;

                let touched_len = db.in_transaction(|tx| {
                    let mut touched_counts = cand_stats.territory_counts.clone();
                    for (tid, c) in &votes_stats.territory_counts {
                        *touched_counts.entry(tid.clone()).or_insert(0) += *c;
                    }
                    for (tid, rec_cnt) in &touched_counts {
                        all_touched.insert(tid.clone());
                        upsert_data_provenance_db(
                            tx,
                            tid,
                            "D",
                            source_code,
                            source_label,
                            "ingested",
                            Some(year),
                            *rec_cnt as i64,
                            Some(&cand_url),
                            Some(&cand_hash),
                            &format!(
                                "Ciclo TSE {year} ingerido de CSV local: {} mandatos eleitos, {} votos municipais. {votes_note}",
                                cand_stats.mandates_upserted, votes_stats.votes_upserted
                            ),
                            &now,
                        )?;
                    }
                    Ok(touched_counts.len())
                })?;

                total_mandates += cand_stats.mandates_upserted;
                total_votes += votes_stats.votes_upserted;
                let joined_paths = cand_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                cycle_reports.push(TseCycleReport {
                    year,
                    source_code: String::from(source_code),
                    cand_url,
                    votes_url,
                    cand_cache_path: Some(joined_paths),
                    votes_cache_path,
                    cand_sha256: Some(cand_hash),
                    votes_sha256: votes_hash,
                    status: String::from("ingested"),
                    detail: format!(
                        "{} mandatos eleitos e {} registros de votação municipal ingeridos (ciclo {year}). {votes_note}",
                        cand_stats.mandates_upserted, votes_stats.votes_upserted
                    ),
                    candidates_rows_read: cand_stats.rows_read,
                    mandates_upserted: cand_stats.mandates_upserted,
                    votes_rows_read: votes_stats.rows_read,
                    votes_upserted: votes_stats.votes_upserted,
                    territories_touched: touched_len,
                });
            }
        }
    }

    // Complemento oficial para o ciclo 2022: 513 Deputados Federais reais (57ª Legislatura)
    // via API Oficial da Câmara dos Deputados (mesmo quando cdn.tse.jus.br retorna HTTP 403 WAF).
    let camara_report = if requested_years.contains(&2022) {
        let rep = sync_camara_deputies_2022_db(
            db,
            raw_cache_dir,
            normalized_uf.as_deref(),
            online,
        )
        .await?;
        total_mandates += rep.deputies_upserted;
        Some(rep)
    } else {
        None
    };

    Ok(TseSyncReport {
        years_requested: requested_years,
        uf_filter: normalized_uf,
        raw_cache_dir: raw_cache_dir.display().to_string(),
        cycles: cycle_reports,
        camara_deputies_2022: camara_report,
        total_mandates_upserted: total_mandates,
        total_votes_upserted: total_votes,
        total_territories_touched: all_touched.len(),
    })
}

#[derive(Debug, Clone)]
pub struct TseDumpSyncInput<'a> {
    pub cand_zip: Option<&'a Path>,
    pub votes_zip: Option<&'a Path>,
    pub accounts_zip: Option<&'a Path>,
    pub year: i64,
    pub expected_cand_sha256: Option<&'a str>,
    pub expected_votes_sha256: Option<&'a str>,
    pub expected_accounts_sha256: Option<&'a str>,
    pub uf_filter: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseDumpSyncReport {
    pub year: i64,
    pub source_code: String,
    pub cand_zip_path: Option<String>,
    pub votes_zip_path: Option<String>,
    #[serde(default)]
    pub accounts_zip_path: Option<String>,
    pub cand_sha256: Option<String>,
    pub votes_sha256: Option<String>,
    #[serde(default)]
    pub accounts_sha256: Option<String>,
    pub candidates_rows_read: usize,
    pub mandates_upserted: usize,
    pub votes_rows_read: usize,
    pub votes_upserted: usize,
    #[serde(default)]
    pub accounts_rows_read: usize,
    #[serde(default)]
    pub pj_donors_matched: usize,
    #[serde(default)]
    pub pj_suppliers_matched: usize,
    #[serde(default)]
    pub pf_masked_records: usize,
    #[serde(default)]
    pub contractors_crossref_updated: usize,
    #[serde(default)]
    pub contracts_crossref_updated: usize,
    pub territories_touched: usize,
    pub ledger_seq: i64,
}

fn verify_zip_sha256(
    path: &Path,
    expected_hex: Option<&str>,
    label: &str,
) -> StoreResult<String> {
    if !path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo ZIP TSE ({label}) não encontrado: {}",
            path.display()
        )));
    }
    if !is_valid_zip_file(path) {
        return Err(StoreError::BadRequest(format!(
            "Arquivo {label} ({}) não é um ZIP válido.",
            path.display()
        )));
    }
    let actual = sha256_file_streaming(path)?;
    if let Some(exp_raw) = expected_hex {
        let exp = exp_raw.trim().to_ascii_lowercase();
        if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::BadRequest(format!(
                "Hash SHA-256 esperado inválido para {label}: '{exp_raw}' (esperados 64 hex)."
            )));
        }
        if actual != exp {
            return Err(StoreError::BadRequest(format!(
                "SHA-256 mismatch para {label} ({}): esperado {exp}, obtido {actual}. Ingestão abortada.",
                path.display()
            )));
        }
    }
    Ok(actual)
}

/// Ingere dumps locais ou de espelho (`consulta_cand_<year>.zip`,
/// `votacao_candidato_munzona_<year>.zip` e/ou `prestacao_de_contas_eleitorais_candidatos_<year>.zip`)
/// com verificação estrita de `SHA-256` antes de abrir qualquer transação, atualizando
/// `mandates`, `mandate_territory_votes`, cruzamentos Zero-PII em `contractors`/`public_contracts`,
/// `territory_indicators`, `territory_data_provenance` e `audit_ledger`.
pub fn sync_tse_dump(
    db_path: &Path,
    input: &TseDumpSyncInput<'_>,
) -> StoreResult<TseDumpSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_tse_dump_db(&db, input)
}

/// Versão dual-SQL de [`sync_tse_dump`] operando sobre [`CivicSqlDb`].
pub fn sync_tse_dump_db(
    db: &CivicSqlDb,
    input: &TseDumpSyncInput<'_>,
) -> StoreResult<TseDumpSyncReport> {
    if !matches!(input.year, 2020 | 2022 | 2024 | 2026) {
        return Err(StoreError::BadRequest(format!(
            "Ano eleitoral TSE inválido: {} (esperado 2020, 2022, 2024 ou 2026).",
            input.year
        )));
    }
    if input.cand_zip.is_none() && input.accounts_zip.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Informe ao menos --cand-zip ou --accounts-zip.",
        )));
    }
    if input.cand_zip.is_none() && input.expected_cand_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-cand-sha256 informado sem --cand-zip.",
        )));
    }
    if input.votes_zip.is_none() && input.expected_votes_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-votes-sha256 informado sem --votes-zip.",
        )));
    }
    if input.accounts_zip.is_none() && input.expected_accounts_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-accounts-sha256 informado sem --accounts-zip.",
        )));
    }

    // 1. Verificação estrita de integridade SHA-256 ANTES de qualquer escrita no banco.
    let cand_hash = match input.cand_zip {
        Some(cp) => Some(verify_zip_sha256(
            cp,
            input.expected_cand_sha256,
            "consulta_cand",
        )?),
        None => None,
    };
    let votes_hash = match input.votes_zip {
        Some(vp) => Some(verify_zip_sha256(
            vp,
            input.expected_votes_sha256,
            "votacao_candidato_munzona",
        )?),
        None => None,
    };
    let accounts_hash = match input.accounts_zip {
        Some(ap) => Some(verify_zip_sha256(
            ap,
            input.expected_accounts_sha256,
            "prestacao_de_contas_eleitorais",
        )?),
        None => None,
    };

    let normalized_uf = input
        .uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let (source_code, source_label) = provenance_meta_for_year(input.year);
    let cand_url = tse_cand_url(input.year);
    let accounts_url = tse_accounts_url(input.year);
    let ref_date = current_reference_date_ymd();
    let now = utc_now_iso();

    db.init_schema()?;
    let (cand_stats, votes_stats, acc_stats, touched_len, ledger_entry) = db.in_transaction(|tx| {
        let mut cand_stats = CandidatesStreamStats::default();
        if let Some(cp) = input.cand_zip {
            let zip_file = File::open(cp).map_err(|e| {
                StoreError::BadRequest(format!(
                    "Erro ao abrir ZIP TSE {}: {e}",
                    cp.display()
                ))
            })?;
            let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                StoreError::BadRequest(format!(
                    "ZIP TSE inválido {}: {e}",
                    cp.display()
                ))
            })?;
            let entries = select_zip_csv_entries(
                &mut archive,
                normalized_uf.as_deref(),
                !matches!(input.year, 2020 | 2024),
            );
            for entry_name in entries {
                let entry = archive.by_name(&entry_name).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao ler entrada {entry_name} em {}: {e}",
                        cp.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(64 * 1024, entry);
                let part = ingest_tse_candidates_stream_db(
                    tx,
                    &mut reader,
                    input.year,
                    normalized_uf.as_deref(),
                    &cand_url,
                    &ref_date,
                    &now,
                )?;
                cand_stats.rows_read += part.rows_read;
                cand_stats.mandates_upserted += part.mandates_upserted;
                for (tid, c) in part.territory_counts {
                    *cand_stats.territory_counts.entry(tid).or_insert(0) += c;
                }
            }
        }

        let mut votes_stats = VotesStreamStats::default();
        if let Some(vp) = input.votes_zip {
            let zip_file = File::open(vp).map_err(|e| {
                StoreError::BadRequest(format!(
                    "Erro ao abrir ZIP votação TSE {}: {e}",
                    vp.display()
                ))
            })?;
            let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                StoreError::BadRequest(format!(
                    "ZIP votação TSE inválido {}: {e}",
                    vp.display()
                ))
            })?;
            let entries = select_zip_csv_entries(&mut archive, normalized_uf.as_deref(), false);
            for entry_name in entries {
                let entry = archive.by_name(&entry_name).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao ler entrada {entry_name} em {}: {e}",
                        vp.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(64 * 1024, entry);
                let part =
                    ingest_tse_votes_stream_db(tx, &mut reader, input.year, normalized_uf.as_deref())?;
                votes_stats.rows_read += part.rows_read;
                votes_stats.votes_upserted += part.votes_upserted;
                for (tid, c) in part.territory_counts {
                    *votes_stats.territory_counts.entry(tid).or_insert(0) += c;
                }
            }
        }

        let mut acc_stats = TseAccountsCrossRefReport::default();
        if let (Some(ap), Some(ah)) = (input.accounts_zip, accounts_hash.as_deref()) {
            let zip_file = File::open(ap).map_err(|e| {
                StoreError::BadRequest(format!(
                    "Erro ao abrir ZIP prestação de contas TSE {}: {e}",
                    ap.display()
                ))
            })?;
            let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                StoreError::BadRequest(format!(
                    "ZIP prestação de contas TSE inválido {}: {e}",
                    ap.display()
                ))
            })?;
            let entries = select_accounts_zip_csv_entries(&mut archive, normalized_uf.as_deref());
            let lookup = TerritoryAuthorityLookup::load_db(tx)?;
            let mut acc = TseAccountsAccumulator::default();
            for entry_name in entries {
                let entry = archive.by_name(&entry_name).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao ler entrada {entry_name} em {}: {e}",
                        ap.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(64 * 1024, entry);
                ingest_tse_accounts_stream_into_acc(
                    &mut reader,
                    &lookup,
                    input.year,
                    normalized_uf.as_deref(),
                    &mut acc,
                )?;
            }
            acc_stats = persist_tse_accounts_crossref_db(
                tx,
                &acc,
                input.year,
                &accounts_url,
                ah,
                &now,
            )?;
        }

        let mut touched_counts = cand_stats.territory_counts.clone();
        for (tid, c) in &votes_stats.territory_counts {
            *touched_counts.entry(tid.clone()).or_insert(0) += *c;
        }

        let votes_note = match &votes_hash {
            Some(vh) => format!(
                "Votação nominal ingerida ({} registros; SHA-256 {vh}).",
                votes_stats.votes_upserted
            ),
            None => String::from("Somente mandatos (consulta_cand) ingeridos."),
        };

        if let Some(ref ch) = cand_hash {
            for (tid, rec_cnt) in &touched_counts {
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "D",
                    source_code,
                    source_label,
                    "ingested",
                    Some(input.year),
                    *rec_cnt as i64,
                    Some(&cand_url),
                    Some(ch),
                    &format!(
                        "Dump TSE {} verificado via SHA-256: {} mandatos (eleitos + suplentes), {} votos municipais/zona. {votes_note}",
                        input.year, cand_stats.mandates_upserted, votes_stats.votes_upserted
                    ),
                    &now,
                )?;
            }
        }

        for tid in acc_stats.territory_counts.keys() {
            touched_counts.entry(tid.clone()).or_insert(0);
        }

        let ledger_entry = append_event_tx(
            tx,
            "tse_dump_ingested",
            &format!("tse:{}", input.year),
            &json!({
                "year": input.year,
                "source_code": source_code,
                "cand_zip": input.cand_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                "cand_sha256": cand_hash,
                "votes_zip": input.votes_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                "votes_sha256": votes_hash,
                "accounts_zip": input.accounts_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                "accounts_sha256": accounts_hash,
                "mandates_upserted": cand_stats.mandates_upserted,
                "votes_upserted": votes_stats.votes_upserted,
                "contractors_crossref_updated": acc_stats.contractors_crossref_updated,
                "contracts_crossref_updated": acc_stats.contracts_crossref_updated,
                "territories_touched": touched_counts.len(),
            }),
            Some(&now),
        )?;

        Ok((cand_stats, votes_stats, acc_stats, touched_counts.len(), ledger_entry))
    })?;

    Ok(TseDumpSyncReport {
        year: input.year,
        source_code: String::from(source_code),
        cand_zip_path: input.cand_zip.map(|p| p.display().to_string()),
        votes_zip_path: input.votes_zip.map(|p| p.display().to_string()),
        accounts_zip_path: input.accounts_zip.map(|p| p.display().to_string()),
        cand_sha256: cand_hash,
        votes_sha256: votes_hash,
        accounts_sha256: accounts_hash,
        candidates_rows_read: cand_stats.rows_read,
        mandates_upserted: cand_stats.mandates_upserted,
        votes_rows_read: votes_stats.rows_read,
        votes_upserted: votes_stats.votes_upserted,
        accounts_rows_read: acc_stats.rows_read,
        pj_donors_matched: acc_stats.pj_donor_records,
        pj_suppliers_matched: acc_stats.pj_supplier_records,
        pf_masked_records: acc_stats.pf_masked_records,
        contractors_crossref_updated: acc_stats.contractors_crossref_updated,
        contracts_crossref_updated: acc_stats.contracts_crossref_updated,
        territories_touched: touched_len,
        ledger_seq: ledger_entry.seq,
    })
}

fn ingest_votes_dataset_db(
    db: &CivicSqlDb,
    dataset: CachedDataset,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<(Option<String>, Option<String>, VotesStreamStats, String)> {
    match dataset {
        CachedDataset::Unavailable { detail, .. } => {
            Ok((None, None, VotesStreamStats::default(), detail))
        }
        CachedDataset::ZipFile { path, sha256 } => {
            let stats = db.in_transaction(|tx| {
                let mut stats = VotesStreamStats::default();
                let zip_file = File::open(&path).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao abrir ZIP votação TSE {}: {e}",
                        path.display()
                    ))
                })?;
                let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "ZIP votação TSE inválido {}: {e}",
                        path.display()
                    ))
                })?;
                let entries = select_zip_csv_entries(&mut archive, uf_filter, false);
                for entry_name in entries {
                    let entry = archive.by_name(&entry_name).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "Erro ao ler entrada {entry_name} em {}: {e}",
                            path.display()
                        ))
                    })?;
                    let mut reader = BufReader::with_capacity(64 * 1024, entry);
                    let part = ingest_tse_votes_stream_db(tx, &mut reader, year, uf_filter)?;
                    stats.rows_read += part.rows_read;
                    stats.votes_upserted += part.votes_upserted;
                    for (tid, c) in part.territory_counts {
                        *stats.territory_counts.entry(tid).or_insert(0) += c;
                    }
                }
                Ok(stats)
            })?;
            Ok((
                Some(path.display().to_string()),
                Some(sha256),
                stats,
                String::from("Votação nominal município/zona ingerida com sucesso."),
            ))
        }
        CachedDataset::CsvFiles { paths, sha256 } => {
            let stats = db.in_transaction(|tx| {
                let mut stats = VotesStreamStats::default();
                for p in &paths {
                    let f = File::open(p).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "Erro ao abrir CSV votação TSE {}: {e}",
                            p.display()
                        ))
                    })?;
                    let mut reader = BufReader::with_capacity(64 * 1024, f);
                    let part = ingest_tse_votes_stream_db(tx, &mut reader, year, uf_filter)?;
                    stats.rows_read += part.rows_read;
                    stats.votes_upserted += part.votes_upserted;
                    for (tid, c) in part.territory_counts {
                        *stats.territory_counts.entry(tid).or_insert(0) += c;
                    }
                }
                Ok(stats)
            })?;
            let joined = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Ok((
                Some(joined),
                Some(sha256),
                stats,
                String::from("Votação nominal município/zona ingerida de CSV local."),
            ))
        }
    }
}

/// Importa CSV oficial `consulta_cand_{ANO}.csv` (suportando 2020/2022/2024/2026, eleitos + suplentes,
/// classificação `ended`/`in_office`/`elected_transition_2027` com `term_start`/`term_end` reais).
pub fn import_tse_candidates_csv(db_path: &Path, csv_path: &Path) -> StoreResult<BatchImportReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    import_tse_candidates_csv_db(&db, csv_path)
}

fn infer_year_from_path(path: &Path, fallback: i64) -> i64 {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    for yr in [2026_i64, 2024, 2022, 2020] {
        if name.contains(&yr.to_string()) {
            return yr;
        }
    }
    fallback
}

/// Versão dual-SQL de [`import_tse_candidates_csv`] operando sobre [`CivicSqlDb`].
pub fn import_tse_candidates_csv_db(db: &CivicSqlDb, csv_path: &Path) -> StoreResult<BatchImportReport> {
    if !csv_path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo CSV TSE não encontrado: {}",
            csv_path.display()
        )));
    }
    let file_hash = sha256_file_streaming(csv_path)?;
    let default_year = infer_year_from_path(csv_path, 2024);
    let (source_code, source_label) = provenance_meta_for_year(default_year);
    let cand_url = tse_cand_url(default_year);
    let ref_date = current_reference_date_ymd();
    let now = utc_now_iso();

    db.init_schema()?;
    let stats = db.in_transaction(|tx| {
        let f = File::open(csv_path).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao abrir CSV TSE {}: {e}", csv_path.display()))
        })?;
        let mut reader = BufReader::with_capacity(64 * 1024, f);
        let stats = ingest_tse_candidates_stream_db(
            tx,
            &mut reader,
            default_year,
            None,
            &cand_url,
            &ref_date,
            &now,
        )?;

        for (tid, cnt) in &stats.territory_counts {
            upsert_data_provenance_db(
                tx,
                tid,
                "D",
                source_code,
                source_label,
                "ingested",
                Some(default_year),
                *cnt as i64,
                Some(&cand_url),
                Some(&file_hash),
                &format!(
                    "Mandatos reais ({default_year}, eleitos + suplentes) importados de CSV oficial do TSE."
                ),
                &now,
            )?;
        }
        Ok(stats)
    })?;

    Ok(BatchImportReport {
        source_code: String::from("tse_eleicoes_csv"),
        rows_read: stats.rows_read,
        rows_imported: stats.mandates_upserted,
        territories_touched: stats.territory_counts.len(),
        file_sha256: file_hash,
    })
}

// ============================================================================
// Prestação de Contas Eleitorais (Receitas/Doadores & Despesas/Fornecedores)
// Política estrita Zero-PII: PJ (14 dígitos) completo + PF estritamente mascarado
// ============================================================================

#[derive(Debug, Clone, Default)]
struct PjCampaignAgg {
    legal_name: String,
    donations_cents: i64,
    donations_count: usize,
    supplier_cents: i64,
    supplier_count: usize,
    cycles: BTreeSet<i64>,
    /// `(sq_candidato, year, role_kind, amount_cents, territory_id)`
    linked_candidates: Vec<(String, i64, &'static str, i64, String)>,
}

#[derive(Debug, Default)]
pub struct TseAccountsAccumulator {
    pub rows_read: usize,
    pub pj_donor_records: usize,
    pub pj_supplier_records: usize,
    pub pf_masked_records: usize,
    by_pj_cnpj: HashMap<String, PjCampaignAgg>,
    /// `(territory_id, year)` -> `(pj_donors_cents, pj_suppliers_cents, pf_masked_count)`
    by_terr_year: HashMap<(String, i64), (i64, i64, usize)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TseAccountsCrossRefReport {
    pub rows_read: usize,
    pub pj_donor_records: usize,
    pub pj_supplier_records: usize,
    pub pf_masked_records: usize,
    pub unique_pj_cnpjs: usize,
    pub contractors_crossref_updated: usize,
    pub contracts_crossref_updated: usize,
    #[serde(skip_serializing)]
    pub territory_counts: HashMap<String, usize>,
}

enum TsePartyDoc {
    Pj { cnpj: String, name: String },
    PfMasked,
}

fn classify_tse_account_doc(raw_doc: &str, raw_name: &str) -> Option<TsePartyDoc> {
    let trimmed = raw_doc.trim();
    if trimmed.is_empty() || trimmed == "-1" || trimmed.eq_ignore_ascii_case("#NULO#") {
        return None;
    }
    if trimmed.contains('*') {
        return Some(TsePartyDoc::PfMasked);
    }
    let digits = digits_only(trimmed);
    if digits.len() == 14 && digits.bytes().any(|b| b != digits.as_bytes()[0]) {
        let name_clean = raw_name.trim();
        let name = if name_clean.is_empty() || name_clean.eq_ignore_ascii_case("#NULO#") {
            format!("CNPJ {digits}")
        } else {
            name_clean.to_owned()
        };
        return Some(TsePartyDoc::Pj { cnpj: digits, name });
    }
    if digits.len() == 11 {
        // Zero-PII: descarta CPF civil e nome pessoal, contabilizando apenas como PF mascarada.
        return Some(TsePartyDoc::PfMasked);
    }
    None
}

fn parse_tse_brl_cents(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("#NULO#") || s == "-1" {
        return None;
    }
    let clean = s.replace(' ', "");
    let val = if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".").parse::<f64>().ok()?
    } else if clean.contains(',') {
        clean.replace(',', ".").parse::<f64>().ok()?
    } else {
        clean.parse::<f64>().ok()?
    };
    (val.is_finite() && val > 0.0).then(|| (val * 100.0).round() as i64)
}

fn select_accounts_zip_csv_entries(
    archive: &mut zip::ZipArchive<File>,
    uf_filter: Option<&str>,
) -> Vec<String> {
    let mut all_csv: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i)
            && let Ok(name) = file.name().map(|n| n.into_owned())
        {
            let low = name.to_ascii_lowercase();
            if low.ends_with(".csv")
                && !name.contains("__MACOSX")
                && (low.contains("receitas_candidatos") || low.contains("despesas_"))
            {
                all_csv.push(name);
            }
        }
    }
    if all_csv.is_empty() {
        for i in 0..archive.len() {
            if let Ok(file) = archive.by_index(i)
                && let Ok(name) = file.name().map(|n| n.into_owned())
                && name.to_ascii_lowercase().ends_with(".csv")
                && !name.contains("__MACOSX")
            {
                all_csv.push(name);
            }
        }
    }
    all_csv.sort();

    if let Some(uf) = uf_filter {
        let uf_suffix = format!("_{}.CSV", uf.trim().to_ascii_uppercase());
        let br_suffix = "_BR.CSV";
        let matched: Vec<String> = all_csv
            .iter()
            .filter(|n| {
                let up = n.to_ascii_uppercase();
                up.ends_with(&uf_suffix) || up.ends_with(br_suffix) || up.ends_with("_BRASIL.CSV")
            })
            .cloned()
            .collect();
        if !matched.is_empty() {
            return matched;
        }
    }
    all_csv
}

fn resolve_account_territory(
    lookup: &TerritoryAuthorityLookup,
    uf_raw: &str,
    ue_raw: &str,
    cargo_up: &str,
) -> Option<String> {
    if cargo_up.contains("PRESIDENTE") {
        return lookup.known_territories.contains("br").then(|| String::from("br"));
    }
    if (cargo_up.contains("PREFEITO") || cargo_up.contains("VEREADOR"))
        && let Some(m) = lookup.resolve_municipality(uf_raw, ue_raw)
    {
        return Some(m.clone());
    }
    if uf_raw.len() == 2 {
        let state_tid = format!("br-{}", uf_raw.to_ascii_lowercase());
        if lookup.known_territories.contains(&state_tid) {
            return Some(state_tid);
        }
    }
    None
}

/// Faz leitura streaming de CSVs `receitas_candidatos_*.csv` ou `despesas_*_candidatos_*.csv`
/// do TSE, descartando PII pessoal (nomes/CPFs) e agregando PJ/PF-mascarados.
fn ingest_tse_accounts_stream_into_acc<R: BufRead>(
    reader: &mut R,
    lookup: &TerritoryAuthorityLookup,
    default_year: i64,
    uf_filter: Option<&str>,
    acc: &mut TseAccountsAccumulator,
) -> StoreResult<()> {
    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV prestação de contas TSE: {e}"))
    })?;
    if header_bytes == 0 {
        return Ok(());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let is_receita = headers.contains_key("NR_CPF_CNPJ_DOADOR") || headers.contains_key("VR_RECEITA");
    let is_despesa = headers.contains_key("NR_CPF_CNPJ_FORNECEDOR")
        || headers.contains_key("VR_DESPESA_CONTRATADA")
        || headers.contains_key("VR_PAGTO_DESPESA");
    if !is_receita && !is_despesa {
        return Ok(());
    }

    let i_ano = headers.get("ANO_ELEICAO").copied();
    let i_uf = headers.get("SG_UF").copied();
    let i_ue = headers.get("NM_UE").copied();
    let i_cargo = headers.get("DS_CARGO").copied();
    let i_sq = headers.get("SQ_CANDIDATO").copied();

    let (i_doc, i_name, i_val, role_kind) = if is_receita {
        (
            headers.get("NR_CPF_CNPJ_DOADOR").copied(),
            headers
                .get("NM_DOADOR_RFB")
                .or_else(|| headers.get("NM_DOADOR"))
                .copied(),
            headers.get("VR_RECEITA").copied(),
            "donor",
        )
    } else {
        (
            headers.get("NR_CPF_CNPJ_FORNECEDOR").copied(),
            headers
                .get("NM_FORNECEDOR_RFB")
                .or_else(|| headers.get("NM_FORNECEDOR"))
                .copied(),
            headers
                .get("VR_DESPESA_CONTRATADA")
                .or_else(|| headers.get("VR_PAGTO_DESPESA"))
                .copied(),
            "supplier",
        )
    };

    let (Some(i_doc), Some(i_val)) = (i_doc, i_val) else {
        return Ok(());
    };
    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler linha CSV prestação de contas TSE: {e}"))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        acc.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let uf_raw = i_uf
            .map(|i| clean_tse_field(fields.get(i)).to_ascii_uppercase())
            .unwrap_or_default();
        if let Some(ref target_uf) = uf_filter_up
            && !uf_raw.is_empty()
            && uf_raw != *target_uf
            && uf_raw != "BR"
        {
            continue;
        }
        let Some(cents) = parse_tse_brl_cents(clean_tse_field(fields.get(i_val))) else {
            continue;
        };
        let raw_doc = clean_tse_field(fields.get(i_doc));
        let raw_name = i_name
            .map(|i| clean_tse_field(fields.get(i)))
            .unwrap_or("");
        let Some(party) = classify_tse_account_doc(raw_doc, raw_name) else {
            continue;
        };

        let year = i_ano
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(default_year);
        let ue_raw = i_ue.map(|i| clean_tse_field(fields.get(i))).unwrap_or("");
        let cargo_up = i_cargo
            .map(|i| normalize_pt_ascii(clean_tse_field(fields.get(i))).to_ascii_uppercase())
            .unwrap_or_default();
        let sq = i_sq
            .map(|i| clean_tse_field(fields.get(i)).to_owned())
            .unwrap_or_default();
        let terr_id = resolve_account_territory(lookup, &uf_raw, ue_raw, &cargo_up);

        match party {
            TsePartyDoc::PfMasked => {
                acc.pf_masked_records += 1;
                if let Some(tid) = terr_id {
                    let e = acc.by_terr_year.entry((tid, year)).or_insert((0, 0, 0));
                    e.2 += 1;
                }
            }
            TsePartyDoc::Pj { cnpj, name } => {
                if role_kind == "donor" {
                    acc.pj_donor_records += 1;
                } else {
                    acc.pj_supplier_records += 1;
                }
                if let Some(ref tid) = terr_id {
                    let e = acc.by_terr_year.entry((tid.clone(), year)).or_insert((0, 0, 0));
                    if role_kind == "donor" {
                        e.0 += cents;
                    } else {
                        e.1 += cents;
                    }
                }
                let agg = acc.by_pj_cnpj.entry(cnpj).or_default();
                if agg.legal_name.is_empty() {
                    agg.legal_name = name;
                }
                agg.cycles.insert(year);
                if role_kind == "donor" {
                    agg.donations_cents += cents;
                    agg.donations_count += 1;
                } else {
                    agg.supplier_cents += cents;
                    agg.supplier_count += 1;
                }
                if agg.linked_candidates.len() < 20 && !sq.is_empty() {
                    agg.linked_candidates.push((
                        sq,
                        year,
                        role_kind,
                        cents,
                        terr_id.unwrap_or_default(),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn repair_tse_polluted_contract_updated_at_tx(tx: &impl SqlExec) -> StoreResult<usize> {
    let rows = tx.query_rows(
        "SELECT id, start_date, updated_at
         FROM public_contracts
         WHERE metadata_json LIKE '%\"tse_contractor_campaign_match\":true%'
           AND start_date IS NOT NULL
           AND length(start_date) = 10",
        &[],
    )?;
    let mut repaired = 0_usize;
    for r in rows {
        let id = r.get_string(0)?;
        let start_date = r.get_string(1)?;
        let updated_at = r.get_string(2)?;
        let valid_date = start_date.as_bytes().get(4) == Some(&b'-')
            && start_date.as_bytes().get(7) == Some(&b'-')
            && start_date[0..4].bytes().all(|b| b.is_ascii_digit())
            && start_date[5..7].bytes().all(|b| b.is_ascii_digit())
            && start_date[8..10].bytes().all(|b| b.is_ascii_digit());
        if !valid_date {
            continue;
        }
        let restored = format!("{start_date}T00:00:00Z");
        if updated_at.as_str() > restored.as_str() {
            tx.execute(
                "UPDATE public_contracts SET updated_at = ?1 WHERE id = ?2",
                &[SqlParam::from(restored), SqlParam::from(id)],
            )?;
            repaired += 1;
        }
    }
    Ok(repaired)
}

/// Cruza doadores/fornecedores PJ de `prestacao_de_contas_eleitorais` contra `contractors`
/// e `public_contracts` (enriquecendo `metadata_json` sem PII e preservando `updated_at`
/// bitemporal para S3*) e grava indicadores + proveniência.
pub fn persist_tse_accounts_crossref_db(
    tx: &impl SqlExec,
    acc: &TseAccountsAccumulator,
    default_year: i64,
    source_url: &str,
    payload_sha256: &str,
    now: &str,
) -> StoreResult<TseAccountsCrossRefReport> {
    let _repaired_s3_clocks = repair_tse_polluted_contract_updated_at_tx(tx)?;
    let contractors: Vec<(String, String, String)> = tx
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let contracts: Vec<(String, String, String, String)> = tx
        .query_rows(
            "SELECT id, contractor_id, territory_id, COALESCE(metadata_json, '{}') FROM public_contracts",
            &[],
        )?
        .into_iter()
        .map(|r| {
            Ok((
                r.get_string(0)?,
                r.get_string(1)?,
                r.get_string(2)?,
                r.get_string(3)?,
            ))
        })
        .collect::<StoreResult<Vec<_>>>()?;

    let mut contracts_by_contractor: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
    for (pc_id, cid, tid, meta) in contracts {
        contracts_by_contractor
            .entry(cid)
            .or_default()
            .push((pc_id, tid, meta));
    }

    let mut known_mandate_ids: HashSet<String> = HashSet::new();
    for r in tx.query_rows("SELECT id FROM mandates", &[])? {
        if let Ok(mid) = r.get_string(0) {
            known_mandate_ids.insert(mid);
        }
    }

    let mut contractors_updated = 0_usize;
    let mut contracts_updated = 0_usize;
    let mut matched_contracts_by_terr: HashMap<String, usize> = HashMap::new();

    for (cid, cnpj_raw, existing_meta) in &contractors {
        let cnpj_14 = digits_only(cnpj_raw);
        let Some(agg) = acc.by_pj_cnpj.get(&cnpj_14) else {
            continue;
        };
        contractors_updated += 1;
        let cycles: Vec<i64> = agg.cycles.iter().copied().collect();
        let linked_json: Vec<Value> = agg
            .linked_candidates
            .iter()
            .map(|(sq, yr, kind, cents, tid)| {
                let cand_mid = format!("mand-tse-{yr}-{sq}");
                let mid_opt = known_mandate_ids.contains(&cand_mid).then_some(cand_mid);
                json!({
                    "mandate_id": mid_opt,
                    "sq_candidato": sq,
                    "election_year": yr,
                    "role_kind": kind,
                    "amount_cents": cents,
                    "territory_id": (!tid.is_empty()).then_some(tid.as_str()),
                })
            })
            .collect();

        let overlay = json!({
            "tse_campaign_crossref": true,
            "tse_donations_total_cents": agg.donations_cents,
            "tse_donations_count": agg.donations_count,
            "tse_supplier_total_cents": agg.supplier_cents,
            "tse_supplier_count": agg.supplier_count,
            "tse_cycles": cycles,
            "tse_linked_mandates": linked_json,
            "tse_accounts_sha256": payload_sha256,
            "tse_checked_at": now,
        })
        .to_string();
        let merged = merge_json_objects(existing_meta, &overlay);
        tx.execute(
            "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
            &[SqlParam::from(merged), SqlParam::from(cid)],
        )?;

        if let Some(pc_list) = contracts_by_contractor.get(cid) {
            let pc_overlay = json!({
                "tse_contractor_campaign_match": true,
                "tse_donations_total_cents": agg.donations_cents,
                "tse_supplier_total_cents": agg.supplier_cents,
                "tse_cycles": cycles,
                "tse_accounts_sha256": payload_sha256,
                "tse_enriched_at": now,
            })
            .to_string();
            for (pc_id, pc_tid, pc_meta) in pc_list {
                let pc_merged = merge_json_objects(pc_meta, &pc_overlay);
                tx.execute(
                    "UPDATE public_contracts SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(pc_merged), SqlParam::from(pc_id)],
                )?;
                contracts_updated += 1;
                *matched_contracts_by_terr.entry(pc_tid.clone()).or_insert(0) += 1;
            }
        }
    }

    let current_year = i64::from(chrono::Datelike::year(&chrono::Utc::now()));
    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'TSE Dados Abertos — Prestação de Contas (Zero-PII)', ?6, ?7, ?8, ?9)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    let mut territory_counts: HashMap<String, usize> = HashMap::new();
    for ((tid, yr), &(don_cents, sup_cents, pf_cnt)) in &acc.by_terr_year {
        let yr_str = yr.to_string();
        let is_prov = i64::from(*yr >= current_year);
        let mut upserts = 0_usize;
        if don_cents > 0 {
            if let Some(scaled) = checked_cents_to_x10000(i128::from(don_cents)) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_doadores_pj_total_brl"),
                        SqlParam::Int(scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!("WARN tse_doadores_pj_total_brl overflow em {tid} ({yr}): skipped");
            }
        }
        if sup_cents > 0 {
            if let Some(scaled) = checked_cents_to_x10000(i128::from(sup_cents)) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_fornecedores_pj_total_brl"),
                        SqlParam::Int(scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!("WARN tse_fornecedores_pj_total_brl overflow em {tid} ({yr}): skipped");
            }
        }
        if pf_cnt > 0 {
            if let Some(scaled) = checked_scale_non_negative_x10000(pf_cnt as f64) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_doadores_pf_mascarados_count"),
                        SqlParam::Int(scaled),
                        SqlParam::from("registros"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!("WARN tse_doadores_pf_mascarados_count overflow em {tid} ({yr}): skipped");
            }
        }
        *territory_counts.entry(tid.clone()).or_insert(0) += upserts;
    }

    let def_yr_str = default_year.to_string();
    let def_is_prov = i64::from(default_year >= current_year);
    for (tid, &cnt) in &matched_contracts_by_terr {
        if let Some(scaled) = checked_scale_non_negative_x10000(cnt as f64) {
            tx.execute(
                ind_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from("tse_contratos_cruzados_campanha_count"),
                    SqlParam::Int(scaled),
                    SqlParam::from("contratos"),
                    SqlParam::Int(default_year),
                    SqlParam::from(source_url),
                    SqlParam::Int(def_is_prov),
                    SqlParam::from(&def_yr_str),
                    SqlParam::from(now),
                ],
            )?;
        } else {
            eprintln!("WARN tse_contratos_cruzados_campanha_count overflow em {tid} ({default_year}): skipped");
        }
        *territory_counts.entry(tid.clone()).or_insert(0) += cnt;
    }

    let source_code = format!("tse_prestacao_contas_{default_year}");
    for (tid, &cnt) in &territory_counts {
        let prov_meta = ProvenanceMeta {
            source_total_records: Some(cnt as i64),
            is_truncated: false,
            reference_period: Some(&def_yr_str),
            is_provisional: default_year >= current_year,
            budget_basis: None,
        };
        upsert_data_provenance_with_meta_db(
            tx,
            tid,
            "D",
            &source_code,
            "TSE Dados Abertos — Prestação de Contas Eleitorais (Zero-PII)",
            "ingested",
            Some(default_year),
            cnt as i64,
            Some(source_url),
            Some(payload_sha256),
            &format!(
                "Prestação de contas TSE {default_year} (Zero-PII): {} doadores PJ, {} fornecedores PJ, {} PF mascarados; {} fornecedores e {} contratos públicos cruzados.",
                acc.pj_donor_records,
                acc.pj_supplier_records,
                acc.pf_masked_records,
                contractors_updated,
                contracts_updated,
            ),
            now,
            &prov_meta,
        )?;
    }

    Ok(TseAccountsCrossRefReport {
        rows_read: acc.rows_read,
        pj_donor_records: acc.pj_donor_records,
        pj_supplier_records: acc.pj_supplier_records,
        pf_masked_records: acc.pf_masked_records,
        unique_pj_cnpjs: acc.by_pj_cnpj.len(),
        contractors_crossref_updated: contractors_updated,
        contracts_crossref_updated: contracts_updated,
        territory_counts,
    })
}

/// Importa arquivo local `.zip` ou `.csv` de `prestacao_de_contas_eleitorais` (Zero-PII)
/// realizando cruzamento com `contractors` e `public_contracts`.
pub fn import_tse_accounts_db(
    db: &CivicSqlDb,
    path: &Path,
    year_opt: Option<i64>,
    uf_filter: Option<&str>,
) -> StoreResult<TseAccountsCrossRefReport> {
    if !path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo TSE prestação de contas não encontrado: {}",
            path.display()
        )));
    }
    let year = year_opt.unwrap_or_else(|| infer_year_from_path(path, 2024));
    let file_hash = sha256_file_streaming(path)?;
    let accounts_url = tse_accounts_url(year);
    let normalized_uf = uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let now = utc_now_iso();

    db.init_schema()?;
    db.in_transaction(|tx| {
        let lookup = TerritoryAuthorityLookup::load_db(tx)?;
        let mut acc = TseAccountsAccumulator::default();
        if is_valid_zip_file(path) {
            let zip_file = File::open(path).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao abrir ZIP {}: {e}", path.display()))
            })?;
            let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
                StoreError::BadRequest(format!("ZIP inválido {}: {e}", path.display()))
            })?;
            let entries = select_accounts_zip_csv_entries(&mut archive, normalized_uf.as_deref());
            for entry_name in entries {
                let entry = archive.by_name(&entry_name).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao ler entrada {entry_name} em {}: {e}",
                        path.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(64 * 1024, entry);
                ingest_tse_accounts_stream_into_acc(
                    &mut reader,
                    &lookup,
                    year,
                    normalized_uf.as_deref(),
                    &mut acc,
                )?;
            }
        } else {
            let f = File::open(path).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao abrir CSV {}: {e}", path.display()))
            })?;
            let mut reader = BufReader::with_capacity(64 * 1024, f);
            ingest_tse_accounts_stream_into_acc(
                &mut reader,
                &lookup,
                year,
                normalized_uf.as_deref(),
                &mut acc,
            )?;
        }
        persist_tse_accounts_crossref_db(tx, &acc, year, &accounts_url, &file_hash, &now)
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use capiba_store::capital_repo::evaluate_qsa_risk_alerts;
    use zip::write::SimpleFileOptions;

    fn write_test_zip(zip_path: &Path, entries: &[(&str, &[u8])]) {
        let f = File::create(zip_path).expect("create zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for &(name, data) in entries {
            zw.start_file(name, opts).expect("start zip entry");
            zw.write_all(data).expect("write zip entry");
        }
        zw.finish().expect("finish zip");
    }

    /// Converte string Unicode para bytes Windows-1252 / Latin-1 (para testar CSVs reais do TSE).
    fn encode_latin1_test(s: &str) -> Vec<u8> {
        s.chars()
            .map(|c| match c {
                '\u{2013}' => 0x96, // en-dash CP1252
                c if (c as u32) <= 0xFF => c as u8,
                _ => b'?',
            })
            .collect()
    }

    #[test]
    fn temporal_classification_covers_2022_2024_2026_and_senator_8yr_term() {
        let dec_2026 = "2026-12-03";

        // Ciclo 2022 em dezembro de 2026
        let gov22 = classify_mandate_cycle(2022, "GOVERNADOR", dec_2026);
        assert_eq!(gov22.term_start, "2023-01-01");
        assert_eq!(gov22.term_end, "2026-12-31");
        assert_eq!(gov22.term_status, "in_office");
        assert_eq!(gov22.status, "active");

        let dep22 = classify_mandate_cycle(2022, "DEPUTADO FEDERAL", dec_2026);
        assert_eq!(dep22.term_start, "2023-02-01");
        assert_eq!(dep22.term_end, "2027-01-31");
        assert_eq!(dep22.term_status, "in_office");
        assert_eq!(dep22.status, "active");

        // Senador eleito em 2022 tem mandato de 8 anos até 2031-01-31!
        let sen22 = classify_mandate_cycle(2022, "SENADOR", dec_2026);
        assert_eq!(sen22.term_start, "2023-02-01");
        assert_eq!(sen22.term_end, "2031-01-31");
        assert_eq!(sen22.term_status, "in_office");
        assert_eq!(sen22.status, "active");

        // Em 2027-02-15: Governador 2022 e Deputado 2022 encerraram, mas Senador 2022 segue in_office!
        let feb_2027 = "2027-02-15";
        assert_eq!(classify_mandate_cycle(2022, "GOVERNADOR", feb_2027).term_status, "ended");
        assert_eq!(classify_mandate_cycle(2022, "GOVERNADOR", feb_2027).status, "ended");
        assert_eq!(classify_mandate_cycle(2022, "DEPUTADO FEDERAL", feb_2027).term_status, "ended");
        assert_eq!(classify_mandate_cycle(2022, "SENADOR", feb_2027).term_status, "in_office");
        assert_eq!(classify_mandate_cycle(2022, "SENADOR", feb_2027).status, "active");

        // Ciclo 2024: Prefeitos, Vices e Vereadores 2025-2028
        let pref24 = classify_mandate_cycle(2024, "PREFEITO", dec_2026);
        assert_eq!(pref24.term_start, "2025-01-01");
        assert_eq!(pref24.term_end, "2028-12-31");
        assert_eq!(pref24.term_status, "in_office");
        assert_eq!(pref24.status, "active");

        // Ciclo 2026 em dezembro de 2026: transição para posse em 2027 (status = 'suspended' antes da posse)
        let pres26 = classify_mandate_cycle(2026, "PRESIDENTE", dec_2026);
        assert_eq!(pres26.term_start, "2027-01-01");
        assert_eq!(pres26.term_end, "2030-12-31");
        assert_eq!(pres26.term_status, "elected_transition_2027");
        assert_eq!(pres26.status, "suspended");

        let sen26 = classify_mandate_cycle(2026, "SENADOR", dec_2026);
        assert_eq!(sen26.term_start, "2027-02-01");
        assert_eq!(sen26.term_end, "2035-01-31");
        assert_eq!(sen26.term_status, "elected_transition_2027");
        assert_eq!(sen26.status, "suspended");

        // Após a posse em 2027-02-15, ciclo 2026 vira in_office e active
        let pres26_office = classify_mandate_cycle(2026, "PRESIDENTE", feb_2027);
        assert_eq!(pres26_office.term_status, "in_office");
        assert_eq!(pres26_office.status, "active");
        let sen26_office = classify_mandate_cycle(2026, "SENADOR", feb_2027);
        assert_eq!(sen26_office.term_status, "in_office");
        assert_eq!(sen26_office.status, "active");
    }

    #[test]
    fn latin1_windows1252_decoding_and_csv_parsing() {
        let latin1 = encode_latin1_test(
            "\"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001\";\"JOÃO AÇÃO – CENTRO\";\"PSB\";\"ELEITO POR MÉDIA\"\r\n",
        );
        let decoded = decode_tse_line(&latin1);
        let cols = parse_tse_csv_line(&decoded);
        assert_eq!(cols.len(), 8);
        assert_eq!(cols[5], "JOÃO AÇÃO – CENTRO");
        assert!(is_elected_status(&cols[7]));
        assert!(!is_elected_status("NÃO ELEITO"));
        assert!(!is_elected_status("SUPLENTE"));
    }

    #[tokio::test]
    async fn sync_tse_cycles_from_cached_zips_ingests_2022_2024_2026_and_votes() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-tse-cycles-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("raw/tse");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        // 1) ZIP 2022 (Latin-1): Governadora, Senadora (8 anos), Dep. Federal, Suplente ignorado, Não eleito ignorado
        let cand_2022 = encode_latin1_test(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2022\";\"PE\";\"PERNAMBUCO\";\"GOVERNADOR\";\"170001600001\";\"RAQUEL LYRA\";\"RAQUEL TEIXEIRA LYRA LUCENA\";\"PSDB\";\"ELEITO\"\n\
             \"2022\";\"PE\";\"PERNAMBUCO\";\"SENADOR\";\"170001600002\";\"TERESA LEITÃO\";\"MARIA TERESA LEITÃO DE MELO\";\"PT\";\"ELEITO\"\n\
             \"2022\";\"PE\";\"PERNAMBUCO\";\"1º SUPLENTE\";\"170001600003\";\"SUPLENTE IGNORADO\";\"SUPLENTE IGNORADO\";\"PT\";\"ELEITO\"\n\
             \"2022\";\"PE\";\"PERNAMBUCO\";\"DEPUTADO FEDERAL\";\"170001600004\";\"PEDRO CAMPOS\";\"PEDRO HENRIQUE DE ANDRADE LIMA CAMPOS\";\"PSB\";\"ELEITO POR QP\"\n\
             \"2022\";\"PE\";\"PERNAMBUCO\";\"DEPUTADO ESTADUAL\";\"170001600005\";\"CANDIDATO NAO ELEITO\";\"CANDIDATO NAO ELEITO\";\"PL\";\"NÃO ELEITO\"\n",
        );
        write_test_zip(
            &cache_dir.join("consulta_cand_2022.zip"),
            &[("consulta_cand_2022_PE.csv", &cand_2022)],
        );

        // Votação 2022 com 2 zonas no Recife + 1º e 2º turno para Governador (deve ficar só 2º turno!)
        let votes_2022 = encode_latin1_test(
            "\"ANO_ELEICAO\";\"NR_TURNO\";\"SG_UF\";\"NM_MUNICIPIO\";\"NR_ZONA\";\"CD_CARGO\";\"SQ_CANDIDATO\";\"QT_VOTOS_NOMINAIS_VALIDOS\"\n\
             \"2022\";\"1\";\"PE\";\"RECIFE\";\"1\";\"3\";\"170001600001\";\"100000\"\n\
             \"2022\";\"2\";\"PE\";\"RECIFE\";\"1\";\"3\";\"170001600001\";\"180000\"\n\
             \"2022\";\"2\";\"PE\";\"RECIFE\";\"2\";\"3\";\"170001600001\";\"120000\"\n\
             \"2022\";\"2\";\"PE\";\"RECIFE\";\"1\";\"3\";\"999999999999\";\"200000\"\n\
             \"2022\";\"1\";\"PE\";\"RECIFE\";\"1\";\"6\";\"170001600004\";\"45000\"\n\
             \"2022\";\"1\";\"PE\";\"RECIFE\";\"2\";\"6\";\"170001600004\";\"35000\"\n",
        );
        write_test_zip(
            &cache_dir.join("votacao_candidato_munzona_2022.zip"),
            &[("votacao_candidato_munzona_2022_PE.csv", &votes_2022)],
        );

        // 2) ZIP 2024 (Latin-1): Prefeito, Vice-Prefeito, Vereadora
        let cand_2024 = encode_latin1_test(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002400001\";\"JOÃO CAMPOS\";\"JOÃO HENRIQUE DE ANDRADE LIMA CAMPOS\";\"PSB\";\"ELEITO\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VICE-PREFEITO\";\"170002400002\";\"VICTOR MARQUES\";\"VICTOR MARQUES ALVES\";\"PCdoB\";\"ELEITO\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002400003\";\"MARIA CONCEIÇÃO REAL\";\"MARIA CONCEIÇÃO SILVA\";\"PSB\";\"ELEITO POR MÉDIA\"\n",
        );
        write_test_zip(
            &cache_dir.join("consulta_cand_2024.zip"),
            &[("consulta_cand_2024_PE.csv", &cand_2024)],
        );

        // 3) ZIP 2026 (UTF-8 com BOM): _BR.csv (Presidente) + _PE.csv (Senadora 2/3) — posse 2027
        let cand_2026_br = "\u{feff}\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2026\";\"BR\";\"BRASIL\";\"PRESIDENTE\";\"280002600001\";\"PRESIDENCIA ELEITA 2026\";\"PRESIDENCIA ELEITA 2026\";\"PT\";\"ELEITO\"\n"
            .as_bytes();
        let cand_2026_pe = "\u{feff}\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2026\";\"PE\";\"PERNAMBUCO\";\"SENADOR\";\"170002600002\";\"SENADORA TRANSICAO 2027\";\"SENADORA TRANSICAO 2027\";\"PSB\";\"ELEITO\"\n"
            .as_bytes();
        write_test_zip(
            &cache_dir.join("consulta_cand_2026.zip"),
            &[
                ("consulta_cand_2026_BR.csv", cand_2026_br),
                ("consulta_cand_2026_PE.csv", cand_2026_pe),
            ],
        );

        let report = sync_tse_cycles(&db, &cache_dir, &[2022, 2024, 2026], Some("PE"), false)
            .await
            .expect("sync tse cycles offline from cached zips");

        assert_eq!(report.cycles.len(), 3);
        assert_eq!(report.cycles[0].year, 2022);
        assert_eq!(report.cycles[0].status, "ingested");
        assert_eq!(report.cycles[0].mandates_upserted, 4); // Gov + Sen + 1º Suplente Sen + Dep Fed (nao eleito ignorado)
        assert_eq!(report.cycles[0].votes_upserted, 2); // Gov (2o turno) + Dep Fed
        assert!(report.cycles[0].cand_sha256.as_ref().is_some_and(|h| h.len() == 64));

        assert_eq!(report.cycles[1].year, 2024);
        assert_eq!(report.cycles[1].status, "ingested");
        assert_eq!(report.cycles[1].mandates_upserted, 3); // Prefeito + Vice + Vereadora

        assert_eq!(report.cycles[2].year, 2026);
        assert_eq!(report.cycles[2].status, "ingested");
        assert_eq!(report.cycles[2].mandates_upserted, 2); // Presidente (_BR) + Senadora (_PE)

        let conn = open_connection(&db).expect("open db");

        // Confirma votos agregados do 2º turno (180k + 120k = 300k, sem somar os 100k do 1º turno!)
        let (gov_votes, gov_share_ppm): (i64, i64) = conn
            .query_row(
                "SELECT nominal_votes, vote_share_ppm FROM mandate_territory_votes
                 WHERE mandate_id = 'mand-tse-2022-170001600001' AND territory_id = 'br-pe-recife' AND election_year = 2022",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("gov votes");
        assert_eq!(gov_votes, 300_000);
        // 300k / (300k + 200k) = 0.6 -> 600_000 ppm
        assert_eq!(gov_share_ppm, 600_000);

        // Confirma Senador 2022 até 2031-01-31
        let (sen22_end, sen22_ts): (String, String) = conn
            .query_row(
                "SELECT term_end, term_status FROM mandates WHERE id = 'mand-tse-2022-170001600002'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("sen 2022");
        assert_eq!(sen22_end, "2031-01-31");
        assert_eq!(sen22_ts, "in_office");

        // Confirma Eleita 2026 como elected_transition_2027 (em 2026) com status = 'suspended'
        let (sen26_end, sen26_status, sen26_ts): (String, String, String) = conn
            .query_row(
                "SELECT term_end, status, term_status FROM mandates WHERE id = 'mand-tse-2026-170002600002'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("sen 2026");
        assert_eq!(sen26_end, "2035-01-31");
        if current_reference_date_ymd().as_str() < "2027-02-01" {
            assert_eq!(sen26_status, "suspended");
            assert_eq!(sen26_ts, "elected_transition_2027");
        } else {
            assert_eq!(sen26_status, "active");
            assert_eq!(sen26_ts, "in_office");
        }

        // Confirma proveniência gravada para os 3 source_codes oficiais
        for (tid, sc) in [
            ("br-pe", "tse_eleicoes_2022_est_fed"),
            ("br-pe-recife", "tse_eleicoes_2024_municipal"),
            ("br-pe", "tse_eleicoes_2026_est_fed"),
        ] {
            let (st, hash): (String, Option<String>) = conn
                .query_row(
                    "SELECT status, payload_sha256 FROM territory_data_provenance
                     WHERE territory_id = ?1 AND source_code = ?2",
                    rusqlite::params![tid, sc],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("provenance row");
            assert_eq!(st, "ingested");
            assert!(hash.is_some_and(|h| h.len() == 64));
        }

        // Confirma cruzamento QSA com mandato do ciclo 2026 (elected_transition_2027)
        conn.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES ('contr-merenda-nordeste', 'SENADORA TRANSICAO 2027', 'hash-sen26', 'Sócio-Administrador', 2026, 'RFB')",
            [],
        )
        .expect("insert qsa");
        let alerts = evaluate_qsa_risk_alerts(&conn, None).expect("qsa alerts");
        assert!(alerts.iter().any(|a| {
            a.alert_kind == "potential_mandate_homonymy_review"
                && a.partner_name == "SENADORA TRANSICAO 2027"
        }));

        // Idempotência: re-execução sobre o mesmo cache não duplica nem viola FKs
        let report2 = sync_tse_cycles(&db, &cache_dir, &[2022, 2024, 2026], Some("PE"), false)
            .await
            .expect("second sync idempotent");
        assert_eq!(report2.cycles[0].mandates_upserted, 4);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn missing_cache_offline_records_connector_pending_honestly() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-tse-pending-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("raw/tse");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let report = sync_tse_cycles(&db, &cache_dir, &[2026], Some("PE"), false)
            .await
            .expect("offline sync");
        assert_eq!(report.cycles.len(), 1);
        assert_eq!(report.cycles[0].status, "connector_pending");
        assert_eq!(report.cycles[0].mandates_upserted, 0);

        let conn = open_connection(&db).expect("open db");
        let st: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance
                 WHERE territory_id = 'br-pe' AND source_code = 'tse_eleicoes_2026_est_fed'",
                [],
                |r| r.get(0),
            )
            .expect("prov 2026");
        assert_eq!(st, "connector_pending");

        let _ = fs::remove_dir_all(&tmp);
    }


    use crate::connectors::inep::import_inep_schools_csv;

    #[test]
    fn batch_importers_and_qsa_alerts_work_deterministically() {
        let tmp = std::env::temp_dir().join(format!("capiba-fase2-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        // 1. Testa importador CSV oficial do TSE (formato real com ';')
        let tse_csv = tmp.join("consulta_cand_2024_PE.csv");
        std::fs::write(
            &tse_csv,
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001999001\";\"MARIA TESTE REAL\";\"PSB\";\"ELEITO POR QP\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001999002\";\"NAO ELEITO EXEMPLO\";\"PL\";\"NÃO ELEITO\"\n",
        )
        .expect("write tse");
        let tse_rep = import_tse_candidates_csv(&db, &tse_csv).expect("import tse");
        assert_eq!(tse_rep.rows_read, 2);
        assert_eq!(tse_rep.rows_imported, 1);

        // 2. Testa importador CSV oficial do INEP (pula privada TP_DEPENDENCIA=4)
        let inep_csv = tmp.join("microdados_ed_basica_2024.csv");
        std::fs::write(
            &inep_csv,
            "CO_ENTIDADE;NO_ENTIDADE;CO_MUNICIPIO;TP_DEPENDENCIA;TP_SITUACAO_FUNCIONAMENTO;DS_ENDERECO;NO_BAIRRO;IN_COMUM_CRECHE\n\
             26199901;ESCOLA MUNICIPAL EXEMPLO INEP;2611606;3;1;RUA DA AURORA;BOA VISTA;0\n\
             26199902;COLEGIO PRIVADO IGNORADO;2611606;4;1;AV BOA VIAGEM;BOA VIAGEM;0\n",
        )
        .expect("write inep");
        let inep_rep = import_inep_schools_csv(&db, &inep_csv).expect("import inep");
        assert_eq!(inep_rep.rows_read, 2);
        assert_eq!(inep_rep.rows_imported, 1);

        // 3. Testa alertas determinísticos QSA (sócio compartilhado + possível homonímia com mandato)
        let conn = open_connection(&db).expect("open");
        conn.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES ('contr-merenda-nordeste', 'MARIA TESTE REAL', 'hash-maria-01', 'Sócio-Administrador', 2026, 'RFB')",
            [],
        )
        .expect("ins qsa 1");
        conn.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES ('contr-manutencao-rede-pe', 'MARIA TESTE REAL', 'hash-maria-01', 'Sócio', 2026, 'RFB')",
            [],
        )
        .expect("ins qsa 2");

        let alerts = evaluate_qsa_risk_alerts(&conn, None).expect("qsa alerts");
        assert!(alerts.iter().any(|a| a.alert_kind == "shared_partner_across_contractors"));
        assert!(alerts.iter().any(|a| a.alert_kind == "potential_mandate_homonymy_review"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn builds_tse_mirror_fallback_urls_cleanly() {
        assert!(build_tse_mirror_urls(None, "consulta_cand", 2024).is_empty());
        assert!(build_tse_mirror_urls(Some("   "), "consulta_cand", 2024).is_empty());
        assert_eq!(
            build_tse_mirror_urls(
                Some("https://mirror.capiba.org/tse/"),
                "votacao_candidato_munzona",
                2024
            ),
            vec![
                "https://mirror.capiba.org/tse/votacao_candidato_munzona_2024.zip",
                "https://mirror.capiba.org/tse/votacao_candidato_munzona/votacao_candidato_munzona_2024.zip",
            ]
        );
    }

    #[test]
    fn sync_tse_dump_verifies_sha256_ingests_votes_ppm_and_rejects_mismatch() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-tse-dump-verified-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let cand_zip = tmp.join("consulta_cand_2024.zip");
        let votes_zip = tmp.join("votacao_candidato_munzona_2024.zip");

        let cand_csv = encode_latin1_test(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170009900001\";\"ANA VERIFICADA\";\"ANA VERIFICADA SILVA\";\"PSOL\";\"ELEITO POR QP\"\n\
             \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170009900002\";\"CARLOS VERIFICADO\";\"CARLOS VERIFICADO LIMA\";\"PT\";\"ELEITO POR MEDIA\"\n",
        );
        write_test_zip(&cand_zip, &[("consulta_cand_2024_PE.csv", &cand_csv)]);

        let votes_csv = encode_latin1_test(
            "\"ANO_ELEICAO\";\"NR_TURNO\";\"SG_UF\";\"NM_MUNICIPIO\";\"NR_ZONA\";\"CD_CARGO\";\"SQ_CANDIDATO\";\"QT_VOTOS_NOMINAIS_VALIDOS\"\n\
             \"2024\";\"1\";\"PE\";\"RECIFE\";\"1\";\"13\";\"170009900001\";\"30000\"\n\
             \"2024\";\"1\";\"PE\";\"RECIFE\";\"2\";\"13\";\"170009900001\";\"10000\"\n\
             \"2024\";\"1\";\"PE\";\"RECIFE\";\"1\";\"13\";\"170009900002\";\"60000\"\n",
        );
        write_test_zip(
            &votes_zip,
            &[("votacao_candidato_munzona_2024_PE.csv", &votes_csv)],
        );

        let cand_sha = sha256_file_streaming(&cand_zip).expect("cand sha");
        let votes_sha = sha256_file_streaming(&votes_zip).expect("votes sha");
        let bad_sha = "0".repeat(64);

        // 1. Mismatch de hash em cand-zip deve falhar ANTES de alterar o banco
        let err_cand = sync_tse_dump(
            &db,
            &TseDumpSyncInput {
                cand_zip: Some(&cand_zip),
                votes_zip: Some(&votes_zip),
                accounts_zip: None,
                year: 2024,
                expected_cand_sha256: Some(&bad_sha),
                expected_votes_sha256: Some(&votes_sha),
                expected_accounts_sha256: None,
                uf_filter: None,
            },
        )
        .expect_err("cand hash mismatch must abort");
        assert!(err_cand.to_string().contains("SHA-256 mismatch"));

        // 2. Mismatch de hash em votes-zip deve falhar ANTES de inserir mandatos de cand-zip
        let err_votes = sync_tse_dump(
            &db,
            &TseDumpSyncInput {
                cand_zip: Some(&cand_zip),
                votes_zip: Some(&votes_zip),
                accounts_zip: None,
                year: 2024,
                expected_cand_sha256: Some(&cand_sha),
                expected_votes_sha256: Some(&bad_sha),
                expected_accounts_sha256: None,
                uf_filter: None,
            },
        )
        .expect_err("votes hash mismatch must abort");
        assert!(err_votes.to_string().contains("SHA-256 mismatch"));

        let conn = open_connection(&db).expect("open db");
        let count_before: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM mandates WHERE id = 'mand-tse-2024-170009900001'",
                [],
                |r| r.get(0),
            )
            .expect("count before");
        assert_eq!(count_before, 0);

        // 3. Hashes válidos: ingere mandatos, calcula vote_share_ppm, grava proveniência e audit_ledger
        let rep = sync_tse_dump(
            &db,
            &TseDumpSyncInput {
                cand_zip: Some(&cand_zip),
                votes_zip: Some(&votes_zip),
                accounts_zip: None,
                year: 2024,
                expected_cand_sha256: Some(&cand_sha),
                expected_votes_sha256: Some(&votes_sha),
                expected_accounts_sha256: None,
                uf_filter: None,
            },
        )
        .expect("verified dump ingestion succeeds");

        assert_eq!(rep.year, 2024);
        assert_eq!(rep.cand_sha256.as_deref(), Some(cand_sha.as_str()));
        assert_eq!(rep.votes_sha256.as_deref(), Some(votes_sha.as_str()));
        assert_eq!(rep.mandates_upserted, 2);
        assert_eq!(rep.votes_upserted, 2);
        assert!(rep.ledger_seq > 0);

        let (ana_votes, ana_ppm): (i64, i64) = conn
            .query_row(
                "SELECT nominal_votes, vote_share_ppm FROM mandate_territory_votes
                 WHERE mandate_id = 'mand-tse-2024-170009900001'
                   AND territory_id = 'br-pe-recife'
                   AND election_year = 2024",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("ana votes");
        assert_eq!(ana_votes, 40_000);
        // 40_000 / 100_000 = 0.40 -> 400_000 ppm
        assert_eq!(ana_ppm, 400_000);

        let prov_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'tse_eleicoes_2024_municipal'",
                [],
                |r| r.get(0),
            )
            .expect("provenance");
        assert_eq!(prov_status, "ingested");

        let ledger_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_ledger WHERE event_type = 'tse_dump_ingested' AND seq = ?1",
                [rep.ledger_seq],
                |r| r.get(0),
            )
            .expect("ledger");
        assert_eq!(ledger_cnt, 1);
        assert!(capiba_store::ledger_repo::verify_chain(&conn).expect("verify chain").valid);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tse_2020_ended_suplentes_and_prestacao_contas_zero_pii_crossref() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-tse-2020-accounts-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat).expect("seed fixture");

        let conn = open_connection(&db_path).expect("open db");
        let cnpj_contr: String = conn
            .query_row(
                "SELECT cnpj FROM contractors WHERE id = 'contr-merenda-nordeste'",
                [],
                |r| r.get(0),
            )
            .expect("contractor cnpj");
        let cnpj_digits = digits_only(&cnpj_contr);
        conn.execute(
            "UPDATE public_contracts SET updated_at = '2021-06-01T00:00:00Z' WHERE contractor_id = 'contr-merenda-nordeste'",
            [],
        )
        .expect("set baseline updated_at");

        let cand_2020_zip = tmp.join("consulta_cand_2020.zip");
        let cand_2020_csv = encode_latin1_test(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
             \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"PREFEITO 2020\";\"PREFEITO 2020\";\"PSB\";\"ELEITO\"\n\
             \"2020\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002000002\";\"VEREADOR SUPLENTE 2020\";\"VEREADOR SUPLENTE 2020\";\"PT\";\"SUPLENTE\"\n",
        );
        write_test_zip(&cand_2020_zip, &[("consulta_cand_2020_PE.csv", &cand_2020_csv)]);

        let accounts_2020_zip = tmp.join("prestacao_de_contas_eleitorais_candidatos_2020.zip");
        let rec_csv = encode_latin1_test(&format!(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NR_CPF_CNPJ_DOADOR\";\"NM_DOADOR_RFB\";\"VR_RECEITA\"\n\
             \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"{cnpj_digits}\";\"MERENDA NORDESTE LTDA\";\"50000,00\"\n\
             \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"12345678901\";\"JOAO PESSOA FISICA SIGILOSA\";\"1200,00\"\n"
        ));
        let desp_csv = encode_latin1_test(&format!(
            "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NR_CPF_CNPJ_FORNECEDOR\";\"NM_FORNECEDOR_RFB\";\"VR_DESPESA_CONTRATADA\"\n\
             \"2020\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002000002\";\"{cnpj_digits}\";\"MERENDA NORDESTE LTDA\";\"25000,50\"\n"
        ));
        write_test_zip(
            &accounts_2020_zip,
            &[
                ("receitas_candidatos_2020_PE.csv", &rec_csv),
                ("despesas_contratadas_candidatos_2020_PE.csv", &desp_csv),
            ],
        );

        let rep = sync_tse_dump(
            &db_path,
            &TseDumpSyncInput {
                cand_zip: Some(&cand_2020_zip),
                votes_zip: None,
                accounts_zip: Some(&accounts_2020_zip),
                year: 2020,
                expected_cand_sha256: None,
                expected_votes_sha256: None,
                expected_accounts_sha256: None,
                uf_filter: Some("PE"),
            },
        )
        .expect("2020 dump + accounts succeeds");

        assert_eq!(rep.mandates_upserted, 2);
        assert_eq!(rep.pj_donors_matched, 1);
        assert_eq!(rep.pj_suppliers_matched, 1);
        assert_eq!(rep.pf_masked_records, 1);
        assert!(rep.contractors_crossref_updated >= 1);
        assert!(rep.contracts_crossref_updated >= 1);

        // Confirma mandato 2020 encerrado (`ended`) com term_start/term_end reais e suplente
        let (st20, ts20, start20, end20): (String, String, String, String) = conn
            .query_row(
                "SELECT status, term_status, term_start, term_end FROM mandates WHERE id = 'mand-tse-2020-170002000001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("mand 2020");
        assert_eq!(st20, "ended");
        assert_eq!(ts20, "ended");
        assert_eq!(start20, "2021-01-01");
        assert_eq!(end20, "2024-12-31");

        let sup_role: String = conn
            .query_row(
                "SELECT role_title FROM mandates WHERE id = 'mand-tse-2020-170002000002'",
                [],
                |r| r.get(0),
            )
            .expect("suplente 2020");
        assert!(sup_role.contains("Suplente"), "got {sup_role}");

        // Confirma cruzamento Zero-PII em contractors e public_contracts
        let contr_meta: String = conn
            .query_row(
                "SELECT metadata_json FROM contractors WHERE id = 'contr-merenda-nordeste'",
                [],
                |r| r.get(0),
            )
            .expect("contr meta");
        assert!(contr_meta.contains("\"tse_campaign_crossref\":true"));
        assert!(contr_meta.contains("\"tse_donations_total_cents\":5000000"));
        assert!(contr_meta.contains("\"tse_supplier_total_cents\":2500050"));
        assert!(!contr_meta.contains("12345678901"), "Zero-PII: raw CPF must never appear");
        assert!(!contr_meta.contains("JOAO PESSOA FISICA SIGILOSA"), "Zero-PII: PF civil name must never appear");

        let pc_row = conn
            .query_row(
                "SELECT metadata_json, start_date, updated_at FROM public_contracts WHERE contractor_id = 'contr-merenda-nordeste' LIMIT 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .expect("pc meta");
        assert!(pc_row.0.contains("\"tse_contractor_campaign_match\":true"));
        assert!(pc_row.0.contains("\"tse_enriched_at\":"));
        // Regressão Cap. 92 Guard T7: enriquecimento NÃO sobrescreve public_contracts.updated_at
        assert_eq!(pc_row.2, "2021-06-01T00:00:00Z", "updated_at não pode ser reescrito com now()");

        // Regressão backfill S3*: contrato contaminado em execução anterior é restaurado para start_date || T00:00:00Z
        conn.execute(
            "UPDATE public_contracts SET updated_at = '2026-12-06T23:59:59Z' WHERE contractor_id = 'contr-merenda-nordeste'",
            [],
        ).expect("simulate polluted updated_at");
        let db_repair = CivicSqlDb::open_sqlite(&db_path).expect("reopen");
        db_repair.in_transaction(|tx| {
            let fixed = repair_tse_polluted_contract_updated_at_tx(tx)?;
            assert!(fixed >= 1);
            Ok(())
        }).expect("repair");
        let restored_at: String = conn.query_row(
            "SELECT updated_at FROM public_contracts WHERE contractor_id = 'contr-merenda-nordeste' LIMIT 1",
            [], |r| r.get(0),
        ).expect("restored");
        assert_eq!(restored_at, format!("{}T00:00:00Z", pc_row.1));

        let prov_total_recs: i64 = conn.query_row(
            "SELECT source_total_records FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'tse_prestacao_contas_2020'",
            [], |r| r.get(0),
        ).expect("prov recs");
        assert!(prov_total_recs < acc_total_national_lower_check(prov_total_recs, 5));

        let _ = fs::remove_dir_all(&tmp);
    }

    fn acc_total_national_lower_check(prov_recs: i64, max_expected: i64) -> i64 {
        let _ = prov_recs;
        max_expected
    }

}
