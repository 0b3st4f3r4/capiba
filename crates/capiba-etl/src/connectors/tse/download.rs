//! TSE dataset download, mirror fallback, local cache resolution, and ZIP CSV entry selection.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use capiba_core::sha256::{Sha256, hex_encode};
use capiba_store::env_file::get_env_var;
use capiba_store::error::{StoreError, StoreResult};

use crate::common::csv::is_valid_zip_file;
use crate::common::hash::{hash_multiple_files, sha256_file as sha256_file_streaming};
use crate::common::http::build_http_client;

pub const TSE_CDN_CAND_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/consulta_cand";
pub const TSE_CDN_VOTES_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/votacao_candidato_munzona";
pub const TSE_CDN_ACCOUNTS_BASE: &str =
    "https://cdn.tse.jus.br/estatistica/sead/odsele/prestacao_contas";
pub const TSE_MIRROR_ENV_VAR: &str = "CAPIBA_TSE_MIRROR_BASE";

pub fn tse_cand_url(year: i64) -> String {
    format!("{TSE_CDN_CAND_BASE}/consulta_cand_{year}.zip")
}

pub fn tse_votes_url(year: i64) -> String {
    format!("{TSE_CDN_VOTES_BASE}/votacao_candidato_munzona_{year}.zip")
}

pub fn tse_accounts_url(year: i64) -> String {
    format!("{TSE_CDN_ACCOUNTS_BASE}/prestacao_de_contas_eleitorais_candidatos_{year}.zip")
}

/// Builds candidate mirror URLs for a TSE dataset (`consulta_cand` or
/// `votacao_candidato_munzona`) from `CAPIBA_TSE_MIRROR_BASE`.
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
    Downloaded { path: PathBuf, sha256: String },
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

#[derive(Debug, Clone)]
pub(super) enum CachedDataset {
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

/// Resolves a local TSE artifact from cache (`data/raw/tse/`) or performs atomic streaming download.
pub(super) async fn resolve_or_download_tse_dataset(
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

    // Check per-UF cache (ZIP or CSV manually pre-downloaded by the operator)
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

    // Remove corrupted/truncated file on disk before streaming download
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
        // Fallback to community/institutional mirror when `CAPIBA_TSE_MIRROR_BASE` is set.
        let mirror_base = get_env_var(TSE_MIRROR_ENV_VAR);
        let mirror_urls = build_tse_mirror_urls(mirror_base.as_deref(), prefix, year);
        let mut mirror_errors: Vec<String> = Vec::new();
        for m_url in &mirror_urls {
            match client.get(m_url).send().await {
                Ok(m_resp) if m_resp.status().is_success() => {
                    match stream_zip_from_response(m_resp, m_url, &part_path, &national_zip).await?
                    {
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
            format!(
                " Fallback {TSE_MIRROR_ENV_VAR} falhou ({}).",
                mirror_errors.join("; ")
            )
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

/// Opens a ZIP archive cleanly, mapping I/O and format errors to [`StoreError::BadRequest`].
pub(super) fn open_zip_archive(path: &Path, label: &str) -> StoreResult<zip::ZipArchive<File>> {
    let zip_file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {label} {}: {e}", path.display()))
    })?;
    zip::ZipArchive::new(zip_file)
        .map_err(|e| StoreError::BadRequest(format!("{label} inválido {}: {e}", path.display())))
}

/// Collects sorted non-macOS `.csv` entry names from a ZIP archive matching `filter`.
pub(super) fn collect_zip_csv_entries(
    archive: &mut zip::ZipArchive<File>,
    mut filter: impl FnMut(&str) -> bool,
) -> Vec<String> {
    let mut all_csv: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i)
            && let Ok(name) = file.name().map(|n| n.into_owned())
            && name.to_ascii_lowercase().ends_with(".csv")
            && !name.contains("__MACOSX")
            && filter(&name)
        {
            all_csv.push(name);
        }
    }
    all_csv.sort();
    all_csv
}

/// Selects CSV entries from a TSE ZIP archive while avoiding duplicate reading of `_BRASIL.csv`
/// together with `_{UF}.csv`.
pub(super) fn select_zip_csv_entries(
    archive: &mut zip::ZipArchive<File>,
    uf_filter: Option<&str>,
    include_br_national: bool,
) -> Vec<String> {
    let all_csv = collect_zip_csv_entries(archive, |_| true);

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
        // Fallback: read `_BRASIL.csv` when no per-UF file is present
        if let Some(br_all) = all_csv
            .iter()
            .find(|n| n.to_ascii_uppercase().ends_with("_BRASIL.CSV"))
        {
            return vec![br_all.clone()];
        }
        return all_csv;
    }

    // Without UF filter: prefer `_BRASIL.csv` (single consolidated file); otherwise read all per-UF files
    if let Some(br_all) = all_csv
        .iter()
        .find(|n| n.to_ascii_uppercase().ends_with("_BRASIL.CSV"))
    {
        return vec![br_all.clone()];
    }
    all_csv
}

pub(super) fn infer_year_from_path(path: &Path, fallback: i64) -> i64 {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    for yr in [2026_i64, 2024, 2022, 2020] {
        if name.contains(&yr.to_string()) {
            return yr;
        }
    }
    fallback
}
