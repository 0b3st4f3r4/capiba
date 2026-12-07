//! CNES / DataSUS national bulk ZIP ingestion and persistence (`BASE_DE_DADOS_CNES_*.ZIP`).

use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::is_valid_zip_file;
use crate::common::hash::sha256_file;
use crate::common::http::{list_ftp_dir_curl, source_cache_dir, stream_download_ftp_curl};
use crate::common::neighborhood_match::{
    BairroIndex, TargetMunicipalities, TargetMunicipality, resolve_target_municipalities_db,
};

use super::bulk_parse::{
    CnesBulkZipEntries, CnesMunCapacity, ParsedCnesBulkRow, infer_cnes_period_from_filename,
    new_ephemeral_run_salt, parse_beds_from_zip, parse_equipment_from_zip,
    parse_establishments_from_zip, parse_teams_from_zip, parse_workload_from_zip,
    prescan_sus_links_in_zip,
};
use super::{CnesFacility, persist_cnes_facilities_with_extra_db};

const CNES_FTP_DIR_URL: &str = "ftp://ftp.datasus.gov.br/cnes/";
const CNES_DEFAULT_BULK_ZIP: &str = "BASE_DE_DADOS_CNES_202610.ZIP";

const BULK_INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, 'CNES/DataSUS — Base Nacional Bulk (Oficial)', ?6, ?7)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = excluded.metric_value_x10000,
        updated_at = excluded.updated_at";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnesBulkReport {
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub reference_year: i64,
    pub rows_read_estabelecimentos: usize,
    pub rows_read_leitos: usize,
    pub rows_read_carga_horaria: usize,
    #[serde(default)]
    pub rows_read_equipamentos: usize,
    pub municipalities_ingested: usize,
    pub facilities_upserted: usize,
    pub indicators_upserted: usize,
    pub total_leitos_sus: i64,
    pub total_leitos_uti: i64,
    #[serde(default)]
    pub total_leitos_uti_sus: i64,
    #[serde(default)]
    pub total_leitos_uti_total: i64,
    #[serde(default)]
    pub private_sus_facilities_ingested: usize,
    #[serde(default)]
    pub private_2xxx_excluded: usize,
}

struct CnesMunBatchRows {
    uf: String,
    city_name: String,
    facilities: Vec<CnesFacility>,
    extra_meta: HashMap<String, Value>,
}

struct BulkScanFlags {
    has_typed_uti_cols: bool,
    rows_read_carga_horaria: usize,
    has_carga_amb_col: bool,
    has_carga_hosp_col: bool,
    has_carga_outros_col: bool,
    has_equipe_table: bool,
    rows_read_equipamentos: usize,
}

struct BulkPersistContext<'a> {
    ref_year: i64,
    ref_period: Option<&'a str>,
    payload_sha256: &'a str,
    source_url: &'a str,
    now: &'a str,
}

#[derive(Default)]
struct BulkChunkCounts {
    facilities_upserted: usize,
    indicators_upserted: usize,
    municipalities_ingested: usize,
    total_leitos_sus: i64,
    total_leitos_uti_sus: i64,
    total_leitos_uti_total: i64,
}

struct MunicipalityCentroids {
    by_tid: HashMap<String, (Option<f64>, Option<f64>)>,
    by_ibge6: HashMap<String, (f64, f64)>,
}

fn load_municipality_centroids(db: &CivicSqlDb) -> StoreResult<MunicipalityCentroids> {
    let mut by_tid: HashMap<String, (Option<f64>, Option<f64>)> = HashMap::new();
    let mut by_ibge6: HashMap<String, (f64, f64)> = HashMap::new();
    for r in db.query_rows(
        "SELECT id, ibge_code, centroid_lat, centroid_lon FROM territories WHERE level = 'municipality'",
        &[],
    )? {
        let tid = r.get_string(0)?;
        let ibge_opt = r.get_opt_string(1)?;
        let clat = r.get_opt_f64(2)?;
        let clon = r.get_opt_f64(3)?;
        by_tid.insert(tid, (clat, clon));
        if let (Some(code), Some(la), Some(lo)) = (ibge_opt, clat, clon)
            && code.len() >= 6
        {
            by_ibge6.insert(code[..6].to_owned(), (la, lo));
        }
    }
    Ok(MunicipalityCentroids { by_tid, by_ibge6 })
}

fn group_facilities_by_municipality(
    facilities_out: Vec<ParsedCnesBulkRow>,
) -> HashMap<String, CnesMunBatchRows> {
    let mut by_mun_rows: HashMap<String, CnesMunBatchRows> = HashMap::new();
    for row in facilities_out {
        let entry = by_mun_rows
            .entry(row.mun_id)
            .or_insert_with(|| CnesMunBatchRows {
                uf: row.uf,
                city_name: row.city_name,
                facilities: Vec::new(),
                extra_meta: HashMap::new(),
            });
        if let Some(extra) = row.extra_meta {
            entry.extra_meta.insert(row.facility.cnes_code.clone(), extra);
        }
        entry.facilities.push(row.facility);
    }
    by_mun_rows
}

fn build_municipality_cnes_metrics(
    c: &CnesMunCapacity,
    leitos_uti_sus: i64,
    flags: &BulkScanFlags,
) -> Vec<(&'static str, f64, &'static str)> {
    let mut metrics = vec![
        ("cnes_estabelecimentos_publicos_total", c.facilities_count as f64, "unidades"),
        (
            "cnes_estabelecimentos_privados_sus_conveniados",
            c.privados_sus_conveniados as f64,
            "unidades",
        ),
        ("cnes_samu_unidades_sediadas", c.samu_unidades_sediadas as f64, "unidades"),
        ("cnes_samu_centrais_regulacao", c.samu_centrais_regulacao as f64, "centrais"),
        ("cnes_leitos_total", c.leitos_total as f64, "leitos"),
        ("cnes_leitos_sus", c.leitos_sus as f64, "leitos"),
        ("cnes_leitos_uti", leitos_uti_sus as f64, "leitos"),
        ("cnes_leitos_uti_sus", leitos_uti_sus as f64, "leitos"),
        ("cnes_leitos_uti_total", c.leitos_uti_total as f64, "leitos"),
    ];
    if flags.has_typed_uti_cols {
        metrics.push((
            "cnes_leitos_uti_adulto_sus",
            c.leitos_uti_adulto_sus.min(leitos_uti_sus) as f64,
            "leitos",
        ));
        metrics.push((
            "cnes_leitos_uti_pediatrico_sus",
            c.leitos_uti_pediatrico_sus.min(leitos_uti_sus) as f64,
            "leitos",
        ));
        metrics.push((
            "cnes_leitos_uti_neonatal_sus",
            c.leitos_uti_neonatal_sus.min(leitos_uti_sus) as f64,
            "leitos",
        ));
    }
    if flags.rows_read_carga_horaria > 0 {
        metrics.push((
            "cnes_profissionais_sus",
            c.profissionais_hashes.len() as f64,
            "profissionais",
        ));
    }
    if flags.has_carga_amb_col {
        metrics.push(("cnes_carga_horaria_amb_h", c.carga_horaria_amb_h as f64, "horas"));
    }
    if flags.has_carga_hosp_col {
        metrics.push(("cnes_carga_horaria_hosp_h", c.carga_horaria_hosp_h as f64, "horas"));
    }
    if flags.has_carga_outros_col {
        metrics.push(("cnes_carga_horaria_outros_h", c.carga_horaria_outros_h as f64, "horas"));
    }
    if flags.has_carga_amb_col || flags.has_carga_hosp_col || flags.has_carga_outros_col {
        let total_h = c.carga_horaria_amb_h + c.carga_horaria_hosp_h + c.carga_horaria_outros_h;
        metrics.push(("cnes_carga_horaria_sus_total_h", total_h as f64, "horas"));
        let profs = c.profissionais_hashes.len();
        if profs >= 10 {
            metrics.push((
                "cnes_horas_sus_por_profissional_local",
                (total_h as f64) / (profs as f64),
                "horas_por_profissional",
            ));
        }
    }
    if !c.equipes_hashes.is_empty() || flags.has_equipe_table {
        metrics.push(("cnes_equipes_esf", c.equipes_hashes.len() as f64, "equipes"));
    }
    if flags.rows_read_equipamentos > 0 {
        metrics.push((
            "cnes_equipamentos_respiradores_sus",
            c.equip_respiradores_sus as f64,
            "equipamentos",
        ));
        metrics.push((
            "cnes_equipamentos_tomografos_sus",
            c.equip_tomografos_sus as f64,
            "equipamentos",
        ));
        metrics.push((
            "cnes_equipamentos_dialise_sus",
            c.equip_dialise_sus as f64,
            "equipamentos",
        ));
    }
    metrics
}

#[allow(clippy::too_many_arguments)]
fn persist_cnes_bulk_chunk(
    tx: &impl SqlExec,
    mun_chunk: &[TargetMunicipality],
    by_mun_rows: &HashMap<String, CnesMunBatchRows>,
    cap_by_mun: &HashMap<String, CnesMunCapacity>,
    centroids_by_tid: &HashMap<String, (Option<f64>, Option<f64>)>,
    bairro_idx: &BairroIndex,
    flags: &BulkScanFlags,
    ctx: &BulkPersistContext<'_>,
) -> StoreResult<BulkChunkCounts> {
    let mut counts = BulkChunkCounts::default();
    for mun in mun_chunk {
        let cap = cap_by_mun.get(&mun.id);
        let fac_count = cap.map_or(0, |c| c.facilities_count);
        if let Some(mun_rows) = by_mun_rows.get(&mun.id) {
            let (clat, clon) = centroids_by_tid.get(&mun.id).copied().unwrap_or((None, None));
            counts.facilities_upserted += persist_cnes_facilities_with_extra_db(
                tx,
                &mun.id,
                &mun_rows.uf,
                &mun_rows.city_name,
                clat,
                clon,
                &mun_rows.facilities,
                bairro_idx,
                (!mun_rows.extra_meta.is_empty()).then_some(&mun_rows.extra_meta),
                ctx.now,
            )?;
        }
        if let Some(c) = cap {
            counts.municipalities_ingested += 1;
            let leitos_uti_sus = c.leitos_uti_sus.min(c.leitos_sus);
            counts.total_leitos_sus += c.leitos_sus;
            counts.total_leitos_uti_sus += leitos_uti_sus;
            counts.total_leitos_uti_total += c.leitos_uti_total;

            for (key, val, unit) in build_municipality_cnes_metrics(c, leitos_uti_sus, flags) {
                let Some(scaled) = crate::common::checked_scale_metric_x10000(val) else {
                    continue;
                };
                tx.execute(
                    BULK_INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(mun.id.as_str()),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ctx.ref_year),
                        SqlParam::from(ctx.source_url),
                        SqlParam::from(ctx.now),
                    ],
                )?;
                counts.indicators_upserted += 1;
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(fac_count as i64),
                is_truncated: false,
                reference_period: ctx.ref_period,
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                &mun.id,
                "B",
                "cnes_datasus",
                "CNES/DataSUS — Base Nacional Bulk (Estabelecimentos, Leitos e Profissionais SUS)",
                "ingested",
                Some(ctx.ref_year),
                fac_count as i64,
                Some(ctx.source_url),
                Some(ctx.payload_sha256),
                &format!(
                    "{fac_count} estabelecimentos públicos/filantrópicos/privados SUS ({} privados conveniados), {} leitos SUS ({} UTI SUS; {} UTI total), {} profissionais vinculados ingeridos integralmente (sem truncamento).",
                    c.privados_sus_conveniados,
                    c.leitos_sus,
                    leitos_uti_sus,
                    c.leitos_uti_total,
                    c.profissionais_hashes.len()
                ),
                ctx.now,
                &meta,
            )?;
        } else {
            let meta = ProvenanceMeta {
                source_total_records: Some(0),
                is_truncated: false,
                reference_period: ctx.ref_period,
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                &mun.id,
                "B",
                "cnes_datasus",
                "CNES/DataSUS — Base Nacional Bulk (Estabelecimentos, Leitos e Profissionais SUS)",
                "measured_zero",
                Some(ctx.ref_year),
                0,
                Some(ctx.source_url),
                Some(ctx.payload_sha256),
                "Base nacional CNES/DataSUS processada integralmente com 0 estabelecimentos públicos SUS ativos neste município (zero medido).",
                ctx.now,
                &meta,
            )?;
        }
    }
    Ok(counts)
}

fn ingest_cnes_bulk_zip_db(
    db: &CivicSqlDb,
    zip_path: &Path,
    targets: &TargetMunicipalities,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CnesBulkReport> {
    let (ref_year, ref_period) = infer_cnes_period_from_filename(zip_path);
    let mut mun_by_ibge6: HashMap<&str, &TargetMunicipality> =
        HashMap::with_capacity(targets.list.len());
    for m in &targets.list {
        if m.ibge7.len() >= 6 {
            mun_by_ibge6.insert(&m.ibge7[..6], m);
        }
    }

    let f = File::open(zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir ZIP CNES {}: {e}", zip_path.display()))
    })?;
    let mut archive = zip::ZipArchive::new(f).map_err(|e| {
        StoreError::BadRequest(format!("ZIP CNES inválido {}: {e}", zip_path.display()))
    })?;

    let entries = CnesBulkZipEntries::locate(&mut archive)?;
    let sus_flags = prescan_sus_links_in_zip(&mut archive, &entries)?;
    let centroids = load_municipality_centroids(db)?;

    let mut parsed_estabs = parse_establishments_from_zip(
        &mut archive,
        entries.estab_idx,
        &mun_by_ibge6,
        &centroids.by_ibge6,
        &sus_flags,
    )?;

    let run_salt = new_ephemeral_run_salt();
    let (rows_read_leitos, has_typed_uti_cols) = parse_beds_from_zip(
        &mut archive,
        entries.leito_idx,
        &parsed_estabs.unit_to_mun,
        &mut parsed_estabs.cap_by_mun,
    )?;
    let workload = parse_workload_from_zip(
        &mut archive,
        entries.carga_idx,
        &parsed_estabs.unit_to_mun,
        &run_salt,
        &mut parsed_estabs.cap_by_mun,
    )?;
    let rows_read_equipamentos = parse_equipment_from_zip(
        &mut archive,
        entries.tb_equip_idx,
        entries.rl_equip_idx,
        &parsed_estabs.unit_to_mun,
        &mut parsed_estabs.cap_by_mun,
    )?;
    parse_teams_from_zip(
        &mut archive,
        entries.equipe_idx,
        &parsed_estabs.unit_to_mun,
        &mun_by_ibge6,
        &run_salt,
        &mut parsed_estabs.cap_by_mun,
    )?;

    let mun_id_refs: Vec<&str> = targets.list.iter().map(|m| m.id.as_str()).collect();
    let bairro_idx = BairroIndex::load_for_municipalities_db(db, &mun_id_refs)?;
    let by_mun_rows = group_facilities_by_municipality(parsed_estabs.facilities_out);

    let scan_flags = BulkScanFlags {
        has_typed_uti_cols,
        rows_read_carga_horaria: workload.rows_read,
        has_carga_amb_col: workload.has_carga_amb_col,
        has_carga_hosp_col: workload.has_carga_hosp_col,
        has_carga_outros_col: workload.has_carga_outros_col,
        has_equipe_table: entries.equipe_idx.is_some(),
        rows_read_equipamentos,
    };
    let now = utc_now_iso();
    let persist_ctx = BulkPersistContext {
        ref_year,
        ref_period: ref_period.as_deref(),
        payload_sha256,
        source_url,
        now: &now,
    };

    let mut totals = BulkChunkCounts::default();
    for mun_chunk in targets.list.chunks(200) {
        let chunk_counts = db.in_transaction(|tx| {
            persist_cnes_bulk_chunk(
                tx,
                mun_chunk,
                &by_mun_rows,
                &parsed_estabs.cap_by_mun,
                &centroids.by_tid,
                &bairro_idx,
                &scan_flags,
                &persist_ctx,
            )
        })?;
        totals.facilities_upserted += chunk_counts.facilities_upserted;
        totals.indicators_upserted += chunk_counts.indicators_upserted;
        totals.municipalities_ingested += chunk_counts.municipalities_ingested;
        totals.total_leitos_sus += chunk_counts.total_leitos_sus;
        totals.total_leitos_uti_sus += chunk_counts.total_leitos_uti_sus;
        totals.total_leitos_uti_total += chunk_counts.total_leitos_uti_total;
    }

    Ok(CnesBulkReport {
        source_url: source_url.to_owned(),
        cache_path: Some(zip_path.display().to_string()),
        payload_sha256: Some(payload_sha256.to_owned()),
        reference_year: ref_year,
        rows_read_estabelecimentos: parsed_estabs.rows_read_estabelecimentos,
        rows_read_leitos,
        rows_read_carga_horaria: workload.rows_read,
        rows_read_equipamentos,
        municipalities_ingested: totals.municipalities_ingested,
        facilities_upserted: totals.facilities_upserted,
        indicators_upserted: totals.indicators_upserted,
        total_leitos_sus: totals.total_leitos_sus,
        total_leitos_uti: totals.total_leitos_uti_sus,
        total_leitos_uti_sus: totals.total_leitos_uti_sus,
        total_leitos_uti_total: totals.total_leitos_uti_total,
        private_sus_facilities_ingested: parsed_estabs.private_sus_facilities_ingested,
        private_2xxx_excluded: parsed_estabs.private_2xxx_excluded,
    })
}

/// Synchronizes the national CNES/DataSUS bulk dump
/// (`ftp://ftp.datasus.gov.br/cnes/BASE_DE_DADOS_CNES_*.ZIP`) in streaming mode for 100% of
/// public/contracted SUS facilities, beds (including ICU), equipment, and health professionals.
pub async fn sync_cnes_bulk_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CnesBulkReport> {
    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_cache_dir, "cnes");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache CNES: {e}")))?;

    let mut cached_zip = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                && is_valid_zip_file(p)
        })
        .max_by_key(|p| {
            (
                p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_owned(),
                p.metadata().map(|m| m.len()).unwrap_or(0),
            )
        });

    let mut source_url = format!("{CNES_FTP_DIR_URL}{CNES_DEFAULT_BULK_ZIP}");
    if cached_zip.is_none() && online {
        if let Ok(entries) = list_ftp_dir_curl(CNES_FTP_DIR_URL)
            && let Some(latest) = entries
                .into_iter()
                .filter(|n| {
                    let up = n.to_ascii_uppercase();
                    up.starts_with("BASE_DE_DADOS_CNES_") && up.ends_with(".ZIP")
                })
                .max()
        {
            source_url = format!("{CNES_FTP_DIR_URL}{latest}");
        }
        let fname = source_url.rsplit('/').next().unwrap_or(CNES_DEFAULT_BULK_ZIP);
        let dest = cache_dir.join(fname);
        let _sha = stream_download_ftp_curl(&source_url, &dest).map_err(StoreError::BadRequest)?;
        if !is_valid_zip_file(&dest) {
            let _ = std::fs::remove_file(&dest);
            return Err(StoreError::BadRequest(format!(
                "Arquivo CNES baixado de {source_url} não é um ZIP válido."
            )));
        }
        cached_zip = Some(dest);
    }

    let Some(zip_path) = cached_zip else {
        return Err(StoreError::BadRequest(format!(
            "Nenhum ZIP CNES encontrado em {} (execute com --online para baixar de {CNES_FTP_DIR_URL}).",
            cache_dir.display()
        )));
    };

    let sha = sha256_file(&zip_path)?;
    ingest_cnes_bulk_zip_db(db, &zip_path, &targets, &sha, &source_url)
}
