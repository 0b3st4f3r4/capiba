//! Exportação e aplicação atômica de pacotes de corpus ETL (`corpus-bundle.zip` + `corpus-manifest.json`).
//!
//! - `--export-corpus-bundle <out_dir>`: compacta (`VACUUM INTO`), empacota `capiba_brasil.db` +
//!   `static/*.geojson` com deflate (`zip`) e gera `corpus-manifest.json` com SHA-256 e assinatura
//!   híbrida PQC (`ed25519+ml-dsa-65`) opcional.
//! - `--apply-corpus-bundle <in_dir>`: valida SHA-256 (e assinatura PQC se presente), extrai
//!   `static/*.geojson` atomicamente e faz merge das tabelas ETL no banco alvo preservando
//!   tabelas operacionais/federação e chaves de runtime em `authority_units.official_channels_json`.

#[cfg(feature = "sqlite")]
use std::collections::BTreeSet;
#[cfg(feature = "sqlite")]
use std::fs::{self, File};
#[cfg(feature = "sqlite")]
use std::io::{Read, Write};
use std::path::Path;
#[cfg(feature = "sqlite")]
use std::path::{Component, PathBuf};

#[cfg(feature = "sqlite")]
use capiba_core::sha256::{Sha256, hex_encode};
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{HybridPublicKeyInfo, HybridSignatureEnvelope};
#[cfg(feature = "sqlite")]
use capiba_store::pqc::{HybridKeypair, verify_with_public_key};
use capiba_store::sql_db::CivicSqlDb;
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqlParam;
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use zip::CompressionMethod;
#[cfg(feature = "sqlite")]
use zip::write::SimpleFileOptions;

#[cfg(feature = "sqlite")]
use crate::common::hash::sha256_file;
#[cfg(feature = "sqlite")]
use crate::common::merge_official_channels_upsert_sql;

pub const CORPUS_BUNDLE_FILENAME: &str = "corpus-bundle.zip";
pub const CORPUS_MANIFEST_FILENAME: &str = "corpus-manifest.json";
#[cfg(feature = "sqlite")]
const CORPUS_DB_ARCHIVE_PATH: &str = "capiba_brasil.db";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorpusManifestFileEntry {
    pub archive_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusManifest {
    pub schema_version: u32,
    pub created_at: String,
    pub bundle_filename: String,
    pub bundle_sha256: String,
    pub db_sha256: String,
    pub geojson_count: usize,
    pub files: Vec<CorpusManifestFileEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<HybridPublicKeyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<HybridSignatureEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusBundleExportReport {
    pub out_dir: String,
    pub bundle_path: String,
    pub manifest_path: String,
    pub bundle_sha256: String,
    pub db_sha256: String,
    pub geojson_count: usize,
    pub signed_pqc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusBundleApplyReport {
    pub in_dir: String,
    pub db_path: String,
    pub static_dir: String,
    pub bundle_sha256: String,
    pub geojson_extracted: usize,
    pub tables_merged: Vec<String>,
    pub signature_verified: bool,
}

#[cfg(feature = "sqlite")]
fn manifest_signing_message(manifest: &CorpusManifest) -> String {
    format!(
        "capiba:corpus-manifest:v1|{}|{}|{}",
        manifest.bundle_sha256, manifest.db_sha256, manifest.created_at
    )
}

#[cfg(feature = "sqlite")]
fn collect_geojson_files(static_dir: &Path) -> StoreResult<Vec<(String, PathBuf)>> {
    if !static_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_geojson_recursive(static_dir, static_dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[cfg(feature = "sqlite")]
fn collect_geojson_recursive(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> StoreResult<()> {
    let entries = fs::read_dir(cur).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao listar {}: {e}", cur.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler entrada em {}: {e}", cur.display()))
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_geojson_recursive(root, &path, out)?;
        } else if path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("geojson"))
        {
            let rel = path.strip_prefix(root).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao calcular caminho relativo: {e}"))
            })?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((format!("static/{rel_posix}"), path));
        }
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn stream_file_to_zip<W: Write + std::io::Seek>(
    zw: &mut zip::ZipWriter<W>,
    archive_path: &str,
    src_path: &Path,
    opts: SimpleFileOptions,
) -> StoreResult<CorpusManifestFileEntry> {
    zw.start_file(archive_path, opts).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao criar entrada ZIP '{archive_path}': {e}"))
    })?;
    let mut f = File::open(src_path).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", src_path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0_u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler {}: {e}", src_path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        zw.write_all(&buf[..n]).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao gravar '{archive_path}' no ZIP: {e}"))
        })?;
        total += n as u64;
    }
    Ok(CorpusManifestFileEntry {
        archive_path: String::from(archive_path),
        sha256: hex_encode(&hasher.finalize()),
        size_bytes: total,
    })
}

/// Exporta `capiba_brasil.db` (após `VACUUM INTO` no SQLite ou dump para SQLite temporário
/// no PostgreSQL) + `static/**/*.geojson` para `<out_dir>/corpus-bundle.zip` e grava
/// `<out_dir>/corpus-manifest.json`.
#[cfg(feature = "sqlite")]
pub fn export_corpus_bundle(
    db_path: &Path,
    static_dir: &Path,
    out_dir: &Path,
    signing_seed: Option<&str>,
) -> StoreResult<CorpusBundleExportReport> {
    if !db_path.exists() {
        return Err(StoreError::NotFound(format!(
            "Banco SQLite não encontrado para exportação: {}",
            db_path.display()
        )));
    }
    let db = CivicSqlDb::open_sqlite(db_path)?;
    export_corpus_bundle_db(&db, static_dir, out_dir, signing_seed)
}

/// Versão dual-SQL de [`export_corpus_bundle`] operando sobre [`CivicSqlDb`] (SQLite ou PostgreSQL).
#[cfg(not(feature = "sqlite"))]
pub fn export_corpus_bundle_db(
    _db: &CivicSqlDb,
    _static_dir: &Path,
    _out_dir: &Path,
    _signing_seed: Option<&str>,
) -> StoreResult<CorpusBundleExportReport> {
    Err(StoreError::BadRequest(String::from(
        "Exportação de corpus-bundle (.db) requer compilação com `--features sqlite`.",
    )))
}

#[cfg(feature = "sqlite")]
pub fn export_corpus_bundle_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    out_dir: &Path,
    signing_seed: Option<&str>,
) -> StoreResult<CorpusBundleExportReport> {
    fs::create_dir_all(out_dir).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao criar diretório de saída {}: {e}",
            out_dir.display()
        ))
    })?;

    let pid = std::process::id();
    let temp_vacuum_db = out_dir.join(format!(".capiba_brasil.vacuum.{pid}.db"));
    if temp_vacuum_db.exists() {
        let _ = fs::remove_file(&temp_vacuum_db);
    }

    if db.is_postgres() {
        export_corpus_sqlite_snapshot_from_db(db, &temp_vacuum_db)?;
    } else {
        db.with_sqlite_conn(|conn| {
            let escaped = temp_vacuum_db.display().to_string().replace('\'', "''");
            conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
            Ok(())
        })?;
        sanitize_exported_corpus_sqlite(&temp_vacuum_db)?;
    }

    let geojson_files = collect_geojson_files(static_dir)?;
    let bundle_part = out_dir.join(format!("{CORPUS_BUNDLE_FILENAME}.part.{pid}"));
    let bundle_path = out_dir.join(CORPUS_BUNDLE_FILENAME);

    let mut manifest_files = Vec::with_capacity(1 + geojson_files.len());
    let export_res = (|| -> StoreResult<()> {
        let f = File::create(&bundle_part).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao criar {}: {e}", bundle_part.display()))
        })?;
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let db_entry = stream_file_to_zip(&mut zw, CORPUS_DB_ARCHIVE_PATH, &temp_vacuum_db, opts)?;
        manifest_files.push(db_entry);

        for (archive_path, disk_path) in &geojson_files {
            let entry = stream_file_to_zip(&mut zw, archive_path, disk_path, opts)?;
            manifest_files.push(entry);
        }

        zw.finish().map_err(|e| {
            StoreError::BadRequest(format!("Erro ao finalizar ZIP de corpus: {e}"))
        })?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp_vacuum_db);
    if let Err(err) = export_res {
        let _ = fs::remove_file(&bundle_part);
        return Err(err);
    }

    fs::rename(&bundle_part, &bundle_path).map_err(|e| {
        let _ = fs::remove_file(&bundle_part);
        StoreError::BadRequest(format!("Erro ao publicar {}: {e}", bundle_path.display()))
    })?;

    let bundle_sha256 = sha256_file(&bundle_path)?;
    let db_sha256 = manifest_files[0].sha256.clone();
    let created_at = utc_now_iso();

    let mut manifest = CorpusManifest {
        schema_version: 1,
        created_at,
        bundle_filename: String::from(CORPUS_BUNDLE_FILENAME),
        bundle_sha256: bundle_sha256.clone(),
        db_sha256: db_sha256.clone(),
        geojson_count: geojson_files.len(),
        files: manifest_files,
        signer_public_key: None,
        signature: None,
    };

    let mut signed_pqc = false;
    if let Some(seed) = signing_seed.map(str::trim).filter(|s| !s.is_empty()) {
        let kp = HybridKeypair::from_seed_material(seed)?;
        let msg = manifest_signing_message(&manifest);
        let sig = kp.sign(msg.as_bytes())?;
        manifest.signer_public_key = Some(kp.public_key_info());
        manifest.signature = Some(sig);
        signed_pqc = true;
    }

    let manifest_part = out_dir.join(format!("{CORPUS_MANIFEST_FILENAME}.part.{pid}"));
    let manifest_path = out_dir.join(CORPUS_MANIFEST_FILENAME);
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    fs::write(&manifest_part, &manifest_bytes).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao gravar {}: {e}",
            manifest_part.display()
        ))
    })?;
    fs::rename(&manifest_part, &manifest_path).map_err(|e| {
        let _ = fs::remove_file(&manifest_part);
        StoreError::BadRequest(format!(
            "Erro ao publicar {}: {e}",
            manifest_path.display()
        ))
    })?;

    Ok(CorpusBundleExportReport {
        out_dir: out_dir.display().to_string(),
        bundle_path: bundle_path.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        bundle_sha256,
        db_sha256,
        geojson_count: geojson_files.len(),
        signed_pqc,
    })
}

#[cfg(feature = "sqlite")]
fn validate_safe_static_rel_path(archive_path: &str) -> StoreResult<PathBuf> {
    let rel_str = archive_path.strip_prefix("static/").ok_or_else(|| {
        StoreError::BadRequest(format!("Caminho fora de static/: '{archive_path}'"))
    })?;
    if rel_str.is_empty() || rel_str.contains('\\') || !rel_str.ends_with(".geojson") {
        return Err(StoreError::BadRequest(format!(
            "Caminho GeoJSON inválido no pacote: '{archive_path}'"
        )));
    }
    let rel = Path::new(rel_str);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(StoreError::BadRequest(format!(
                    "Path traversal bloqueado no pacote: '{archive_path}'"
                )));
            }
        }
    }
    Ok(rel.to_path_buf())
}

#[cfg(feature = "sqlite")]
fn extract_and_verify_entry(
    entry: &mut zip::read::ZipFile<'_, File>,
    dest_path: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> StoreResult<()> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao criar {}: {e}", parent.display()))
        })?;
    }
    let pid = std::process::id();
    let part_path = dest_path.with_extension(format!("part.{pid}"));
    let write_res = (|| -> StoreResult<(String, u64)> {
        let mut out = File::create(&part_path).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao criar {}: {e}", part_path.display()))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65_536];
        let mut total = 0_u64;
        loop {
            let n = entry.read(&mut buf).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao extrair entrada ZIP: {e}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n]).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao gravar {}: {e}", part_path.display()))
            })?;
            total += n as u64;
        }
        out.sync_all().map_err(|e| {
            StoreError::BadRequest(format!("Erro ao sincronizar {}: {e}", part_path.display()))
        })?;
        Ok((hex_encode(&hasher.finalize()), total))
    })();

    let (actual_sha, actual_size) = match write_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
    };

    if actual_size != expected_size || !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&part_path);
        return Err(StoreError::Crypto(format!(
            "Checksum/tamanho inválido para '{}': esperado {expected_sha256} ({expected_size}B), obtido {actual_sha} ({actual_size}B).",
            entry
                .name()
                .map(|n| n.into_owned())
                .unwrap_or_else(|_| dest_path.display().to_string())
        )));
    }

    fs::rename(&part_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        StoreError::BadRequest(format!("Erro ao mover para {}: {e}", dest_path.display()))
    })?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn bundle_table_exists(conn: &Connection, table_name: &str) -> StoreResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM bundle_db.sqlite_master WHERE type = 'table' AND name = ?1)",
        [table_name],
        |r| r.get(0),
    )?;
    Ok(exists != 0)
}

#[cfg(feature = "sqlite")]
fn sqlite_schema_table_has_column(
    conn: &Connection,
    schema: &str,
    table_name: &str,
    column_name: &str,
) -> bool {
    let sql = format!("PRAGMA {schema}.table_info({table_name})");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    rows.flatten().any(|c| c == column_name)
}

#[cfg(feature = "sqlite")]
fn merge_bundle_tables(conn: &Connection, bundle_db_path: &Path) -> StoreResult<Vec<String>> {
    conn.execute("ATTACH DATABASE ?1 AS bundle_db", [bundle_db_path.to_string_lossy().as_ref()])?;

    let mut merged_tables = Vec::new();
    let bundle_has_codd = sqlite_schema_table_has_column(conn, "bundle_db", "territory_indicators", "codd_tag");
    if bundle_has_codd {
        capiba_store::territory_repo::ensure_territory_indicators_codd_tag_column(conn)?;
    }
    let main_has_codd = sqlite_schema_table_has_column(conn, "main", "territory_indicators", "codd_tag");
    let prev_fk: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap_or(1);
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;

    let merge_res = (|| -> StoreResult<()> {
        let tx = conn.unchecked_transaction()?;

        let steps: &[(&str, &str)] = &[
            (
                "policy_domains",
                "INSERT INTO main.policy_domains (
                    code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description
                 )
                 SELECT code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description
                 FROM bundle_db.policy_domains
                 WHERE 1=1
                 ON CONFLICT(code) DO UPDATE SET
                    popular_label = excluded.popular_label,
                    loa_function_code = excluded.loa_function_code,
                    loa_subfunction_codes = excluded.loa_subfunction_codes,
                    pilot_priority = excluded.pilot_priority,
                    description = excluded.description",
            ),
            (
                "municipalities_catalog",
                "INSERT INTO main.municipalities_catalog (
                    ibge_code, name, uf, state_name, region_name, normalized_name,
                    centroid_lat, centroid_lon, updated_at
                 )
                 SELECT ibge_code, name, uf, state_name, region_name, normalized_name,
                        centroid_lat, centroid_lon, updated_at
                 FROM bundle_db.municipalities_catalog
                 WHERE 1=1
                 ON CONFLICT(ibge_code) DO UPDATE SET
                    name = excluded.name,
                    uf = excluded.uf,
                    state_name = excluded.state_name,
                    region_name = excluded.region_name,
                    normalized_name = excluded.normalized_name,
                    centroid_lat = COALESCE(excluded.centroid_lat, main.municipalities_catalog.centroid_lat),
                    centroid_lon = COALESCE(excluded.centroid_lon, main.municipalities_catalog.centroid_lon),
                    updated_at = excluded.updated_at",
            ),
            (
                "territories",
                "INSERT INTO main.territories (
                    id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json, created_at
                 )
                 SELECT id, parent_id, level, name, ibge_code, geometry_ref,
                        centroid_lat, centroid_lon, metadata_json, created_at
                 FROM bundle_db.territories
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    parent_id = COALESCE(excluded.parent_id, main.territories.parent_id),
                    level = excluded.level,
                    name = excluded.name,
                    ibge_code = COALESCE(excluded.ibge_code, main.territories.ibge_code),
                    geometry_ref = COALESCE(excluded.geometry_ref, main.territories.geometry_ref),
                    centroid_lat = COALESCE(excluded.centroid_lat, main.territories.centroid_lat),
                    centroid_lon = COALESCE(excluded.centroid_lon, main.territories.centroid_lon),
                    metadata_json = CASE
                        WHEN main.territories.metadata_json = '{}' THEN excluded.metadata_json
                        ELSE main.territories.metadata_json
                    END",
            ),
            (
                "authority_units",
                "INSERT INTO main.authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, escalation_target_id, sla_days,
                    policy_domain_code, official_channels_json, active, created_at
                 )
                 SELECT id, parent_unit_id, name, branch, unit_kind, scope_level,
                        can_receive_direct_dispatch, escalation_target_id, sla_days,
                        policy_domain_code, official_channels_json, active, created_at
                 FROM bundle_db.authority_units
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    parent_unit_id = COALESCE(excluded.parent_unit_id, main.authority_units.parent_unit_id),
                    name = excluded.name,
                    branch = excluded.branch,
                    unit_kind = excluded.unit_kind,
                    scope_level = excluded.scope_level,
                    can_receive_direct_dispatch = excluded.can_receive_direct_dispatch,
                    escalation_target_id = COALESCE(excluded.escalation_target_id, main.authority_units.escalation_target_id),
                    sla_days = excluded.sla_days,
                    policy_domain_code = COALESCE(excluded.policy_domain_code, main.authority_units.policy_domain_code),
                    official_channels_json = json_patch(
                        CASE
                            WHEN json_valid(excluded.official_channels_json)
                             AND json_type(excluded.official_channels_json) = 'object'
                            THEN excluded.official_channels_json
                            ELSE '{}'
                        END,
                        CASE
                            WHEN json_valid(main.authority_units.official_channels_json)
                             AND json_type(main.authority_units.official_channels_json) = 'object'
                            THEN main.authority_units.official_channels_json
                            ELSE '{}'
                        END
                    ),
                    active = excluded.active",
            ),
            (
                "authority_territories",
                "INSERT INTO main.authority_territories (
                    authority_unit_id, territory_id, coverage_role
                 )
                 SELECT authority_unit_id, territory_id, coverage_role
                 FROM bundle_db.authority_territories
                 WHERE 1=1
                 ON CONFLICT DO NOTHING",
            ),
            (
                "mandates",
                "INSERT INTO main.mandates (
                    id, authority_unit_id, legislative_house_id, holder_name, role_title,
                    tse_candidate_sq, party_acronym, term_start, term_end, status,
                    election_year, term_status, public_source_url, created_at
                 )
                 SELECT id, authority_unit_id, legislative_house_id, holder_name, role_title,
                        tse_candidate_sq, party_acronym, term_start, term_end, status,
                        election_year, term_status, public_source_url, created_at
                 FROM bundle_db.mandates
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    authority_unit_id = excluded.authority_unit_id,
                    legislative_house_id = excluded.legislative_house_id,
                    holder_name = excluded.holder_name,
                    role_title = excluded.role_title,
                    tse_candidate_sq = COALESCE(excluded.tse_candidate_sq, main.mandates.tse_candidate_sq),
                    party_acronym = COALESCE(excluded.party_acronym, main.mandates.party_acronym),
                    term_start = excluded.term_start,
                    term_end = excluded.term_end,
                    status = excluded.status,
                    election_year = COALESCE(excluded.election_year, main.mandates.election_year),
                    term_status = excluded.term_status,
                    public_source_url = COALESCE(excluded.public_source_url, main.mandates.public_source_url)",
            ),
            (
                "mandate_territory_votes",
                "INSERT INTO main.mandate_territory_votes (
                    mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
                 )
                 SELECT mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
                 FROM bundle_db.mandate_territory_votes
                 WHERE 1=1
                 ON CONFLICT(mandate_id, territory_id, election_year) DO UPDATE SET
                    nominal_votes = excluded.nominal_votes,
                    vote_share_ppm = excluded.vote_share_ppm,
                    source_name = excluded.source_name",
            ),
            (
                "competence_routing_rules",
                "INSERT INTO main.competence_routing_rules (
                    id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind,
                    target_scope_level, authority_unit_id, raci_role, activation_stage,
                    include_top_k_legislators, notes
                 )
                 SELECT id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind,
                        target_scope_level, authority_unit_id, raci_role, activation_stage,
                        include_top_k_legislators, notes
                 FROM bundle_db.competence_routing_rules
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    policy_domain_code = excluded.policy_domain_code,
                    demand_nature = excluded.demand_nature,
                    federative_sphere = excluded.federative_sphere,
                    target_unit_kind = excluded.target_unit_kind,
                    target_scope_level = excluded.target_scope_level,
                    authority_unit_id = excluded.authority_unit_id,
                    raci_role = excluded.raci_role,
                    activation_stage = excluded.activation_stage,
                    include_top_k_legislators = excluded.include_top_k_legislators,
                    notes = excluded.notes",
            ),
            (
                "territory_indicators",
                "INSERT INTO main.territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit,
                    reference_year, source_name, source_url, is_provisional,
                    reference_period, updated_at
                 )
                 SELECT territory_id, metric_key, metric_value_x10000, unit,
                        reference_year, source_name, source_url,
                        COALESCE(is_provisional, 0), reference_period, updated_at
                 FROM bundle_db.territory_indicators
                 WHERE 1=1
                 ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                    metric_value_x10000 = excluded.metric_value_x10000,
                    unit = excluded.unit,
                    source_url = COALESCE(excluded.source_url, main.territory_indicators.source_url),
                    is_provisional = excluded.is_provisional,
                    reference_period = COALESCE(excluded.reference_period, main.territory_indicators.reference_period),
                    updated_at = excluded.updated_at",
            ),
            (
                "public_facilities",
                "INSERT INTO main.public_facilities (
                    id, territory_id, facility_type, managing_sphere, policy_domain_code,
                    managing_authority_id, name, address, lat, lon, source_name,
                    external_id, metadata_json, updated_at
                 )
                 SELECT id, territory_id, facility_type, managing_sphere, policy_domain_code,
                        managing_authority_id, name, address, lat, lon, source_name,
                        external_id, metadata_json, updated_at
                 FROM bundle_db.public_facilities
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    territory_id = excluded.territory_id,
                    facility_type = excluded.facility_type,
                    managing_sphere = excluded.managing_sphere,
                    policy_domain_code = COALESCE(excluded.policy_domain_code, main.public_facilities.policy_domain_code),
                    managing_authority_id = COALESCE(excluded.managing_authority_id, main.public_facilities.managing_authority_id),
                    name = excluded.name,
                    address = COALESCE(excluded.address, main.public_facilities.address),
                    lat = COALESCE(excluded.lat, main.public_facilities.lat),
                    lon = COALESCE(excluded.lon, main.public_facilities.lon),
                    source_name = excluded.source_name,
                    external_id = COALESCE(excluded.external_id, main.public_facilities.external_id),
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at",
            ),
            (
                "community_orgs",
                "INSERT INTO main.community_orgs (
                    id, name, territory_id, org_type, verification_status,
                    public_key_pem, contact_public_json, created_at
                 )
                 SELECT id, name, territory_id, org_type, verification_status,
                        public_key_pem, contact_public_json, created_at
                 FROM bundle_db.community_orgs
                 WHERE 1=1
                 ON CONFLICT DO NOTHING",
            ),
            (
                "contractors",
                "INSERT INTO main.contractors (
                    id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 )
                 SELECT id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 FROM bundle_db.contractors
                 WHERE 1=1
                 ON CONFLICT DO NOTHING",
            ),
            (
                "contractor_partners_qsa",
                "INSERT INTO main.contractor_partners_qsa (
                    contractor_id, partner_name, partner_doc_hash,
                    role_description, reference_year, source_name
                 )
                 SELECT contractor_id, partner_name, partner_doc_hash,
                        role_description, reference_year, source_name
                 FROM bundle_db.contractor_partners_qsa
                 WHERE 1=1
                 ON CONFLICT DO NOTHING",
            ),
            (
                "public_contracts",
                "INSERT INTO main.public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id,
                    policy_domain_code, object_summary, initial_value_cents,
                    amendments_value_cents, paid_value_cents, start_date, end_date,
                    status, source_name, source_url, updated_at
                 )
                 SELECT id, contract_number, contractor_id, authority_unit_id, territory_id,
                        policy_domain_code, object_summary, initial_value_cents,
                        amendments_value_cents, paid_value_cents, start_date, end_date,
                        status, source_name, source_url, updated_at
                 FROM bundle_db.public_contracts
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    contract_number = excluded.contract_number,
                    object_summary = excluded.object_summary,
                    initial_value_cents = excluded.initial_value_cents,
                    amendments_value_cents = excluded.amendments_value_cents,
                    paid_value_cents = excluded.paid_value_cents,
                    end_date = COALESCE(excluded.end_date, main.public_contracts.end_date),
                    status = excluded.status,
                    source_name = excluded.source_name,
                    source_url = COALESCE(excluded.source_url, main.public_contracts.source_url),
                    updated_at = excluded.updated_at",
            ),
            (
                "contract_facilities",
                "INSERT INTO main.contract_facilities (contract_id, facility_id)
                 SELECT contract_id, facility_id
                 FROM bundle_db.contract_facilities
                 WHERE 1=1
                 ON CONFLICT DO NOTHING",
            ),
            (
                "budget_execution_loa",
                "INSERT INTO main.budget_execution_loa (
                    territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                    loa_function_code, authorized_cents, committed_cents,
                    liquidated_cents, paid_cents, source_name, source_url, updated_at
                 )
                 SELECT territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                        loa_function_code, authorized_cents, committed_cents,
                        liquidated_cents, paid_cents, source_name, source_url, updated_at
                 FROM bundle_db.budget_execution_loa
                 WHERE 1=1
                 ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
                    authority_unit_id = COALESCE(excluded.authority_unit_id, main.budget_execution_loa.authority_unit_id),
                    loa_function_code = excluded.loa_function_code,
                    authorized_cents = excluded.authorized_cents,
                    committed_cents = excluded.committed_cents,
                    liquidated_cents = excluded.liquidated_cents,
                    paid_cents = excluded.paid_cents,
                    source_url = COALESCE(excluded.source_url, main.budget_execution_loa.source_url),
                    updated_at = excluded.updated_at",
            ),
            (
                "parliamentary_amendments",
                "INSERT INTO main.parliamentary_amendments (
                    id, mandate_id, territory_id, policy_domain_code, facility_id,
                    fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
                 )
                 SELECT id, mandate_id, territory_id, policy_domain_code, facility_id,
                        fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
                 FROM bundle_db.parliamentary_amendments
                 WHERE 1=1
                 ON CONFLICT(id) DO UPDATE SET
                    allocated_cents = excluded.allocated_cents,
                    paid_cents = excluded.paid_cents,
                    purpose = excluded.purpose,
                    source_name = excluded.source_name,
                    updated_at = excluded.updated_at",
            ),
            (
                "territory_data_provenance",
                "INSERT INTO main.territory_data_provenance (
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, source_url, payload_sha256, detail, checked_at
                 )
                 SELECT territory_id, axis_code, source_code, source_label, status,
                        reference_year, records_count, source_url, payload_sha256, detail, checked_at
                 FROM bundle_db.territory_data_provenance
                 WHERE 1=1
                 ON CONFLICT(territory_id, source_code) DO UPDATE SET
                    axis_code = excluded.axis_code,
                    source_label = excluded.source_label,
                    status = excluded.status,
                    reference_year = excluded.reference_year,
                    records_count = excluded.records_count,
                    source_url = COALESCE(excluded.source_url, main.territory_data_provenance.source_url),
                    payload_sha256 = COALESCE(excluded.payload_sha256, main.territory_data_provenance.payload_sha256),
                    detail = excluded.detail,
                    checked_at = excluded.checked_at",
            ),
            (
                "territory_stoch_snapshots",
                "INSERT INTO main.territory_stoch_snapshots (
                    territory_id, territory_name, territory_level, uf_code,
                    level1_packed_byte, reputation_verdict, leontief_floor_ppm,
                    official_score_ppm, s_epi_ppm, s_vital_ppm, s_gov_ppm,
                    v_struct_ppm, v_op_ppm, critical_vital_alert,
                    opacity_alert, blind_spot_warning, computed_at
                 )
                 SELECT territory_id, territory_name, territory_level, uf_code,
                        level1_packed_byte, reputation_verdict, leontief_floor_ppm,
                        official_score_ppm, s_epi_ppm, s_vital_ppm, s_gov_ppm,
                        v_struct_ppm, v_op_ppm, critical_vital_alert,
                        opacity_alert, blind_spot_warning, computed_at
                 FROM bundle_db.territory_stoch_snapshots
                 WHERE 1=1
                 ON CONFLICT(territory_id) DO UPDATE SET
                    territory_name = excluded.territory_name,
                    territory_level = excluded.territory_level,
                    uf_code = excluded.uf_code,
                    level1_packed_byte = excluded.level1_packed_byte,
                    reputation_verdict = excluded.reputation_verdict,
                    leontief_floor_ppm = excluded.leontief_floor_ppm,
                    official_score_ppm = excluded.official_score_ppm,
                    s_epi_ppm = excluded.s_epi_ppm,
                    s_vital_ppm = excluded.s_vital_ppm,
                    s_gov_ppm = excluded.s_gov_ppm,
                    v_struct_ppm = excluded.v_struct_ppm,
                    v_op_ppm = excluded.v_op_ppm,
                    critical_vital_alert = excluded.critical_vital_alert,
                    opacity_alert = excluded.opacity_alert,
                    blind_spot_warning = excluded.blind_spot_warning,
                    computed_at = excluded.computed_at",
            ),
        ];

        for &(table, sql) in steps {
            if bundle_table_exists(&tx, table)? {
                if table == "territory_indicators" && bundle_has_codd && main_has_codd {
                    tx.execute_batch(
                        "INSERT INTO main.territory_indicators (
                            territory_id, metric_key, metric_value_x10000, unit,
                            reference_year, source_name, source_url, is_provisional,
                            reference_period, codd_tag, updated_at
                         )
                         SELECT territory_id, metric_key, metric_value_x10000, unit,
                                reference_year, source_name, source_url,
                                COALESCE(is_provisional, 0), reference_period,
                                COALESCE(codd_tag, 0), updated_at
                         FROM bundle_db.territory_indicators
                         WHERE 1=1
                         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                            metric_value_x10000 = excluded.metric_value_x10000,
                            unit = excluded.unit,
                            source_url = COALESCE(excluded.source_url, main.territory_indicators.source_url),
                            is_provisional = excluded.is_provisional,
                            reference_period = COALESCE(excluded.reference_period, main.territory_indicators.reference_period),
                            codd_tag = excluded.codd_tag,
                            updated_at = excluded.updated_at",
                    )?;
                } else {
                    tx.execute_batch(sql)?;
                }
                merged_tables.push(String::from(table));
            }
        }

        tx.commit()?;
        Ok(())
    })();

    let _ = conn.execute_batch("DETACH DATABASE bundle_db;");
    if prev_fk != 0 {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    }
    merge_res?;

    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let fk_violations: Vec<(String, i64, String, i64)> = fk_stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    if !fk_violations.is_empty() {
        return Err(StoreError::Conflict(format!(
            "Violação de integridade referencial após merge do pacote corpus: {fk_violations:?}"
        )));
    }

    Ok(merged_tables)
}

#[cfg(feature = "sqlite")]
fn sqlite_source_has_table(src_db: &CivicSqlDb, table_name: &str) -> StoreResult<bool> {
    let row = src_db.query_opt(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        &[SqlParam::from(table_name)],
    )?;
    Ok(row.and_then(|r| r.get_bool(0).ok()).unwrap_or(false))
}

#[cfg(feature = "sqlite")]
fn copy_corpus_tables_between_dbs(
    src_db: &CivicSqlDb,
    dst_db: &CivicSqlDb,
    check_sqlite_master: bool,
) -> StoreResult<Vec<String>> {
    use capiba_store::sql_db::{SqlRow, SqlTx};

    let has_table = |tbl: &str| -> StoreResult<bool> {
        if check_sqlite_master {
            sqlite_source_has_table(src_db, tbl)
        } else {
            Ok(true)
        }
    };

    fn p_str(r: &SqlRow, i: usize) -> StoreResult<SqlParam> {
        Ok(SqlParam::from(r.get_string(i)?))
    }
    fn p_opt_str(r: &SqlRow, i: usize) -> StoreResult<SqlParam> {
        Ok(SqlParam::from(r.get_opt_string(i)?))
    }
    fn p_i64(r: &SqlRow, i: usize) -> StoreResult<SqlParam> {
        Ok(SqlParam::from(r.get_i64(i)?))
    }
    fn p_opt_i64(r: &SqlRow, i: usize) -> StoreResult<SqlParam> {
        Ok(SqlParam::from(r.get_opt_i64(i)?))
    }
    fn p_opt_f64(r: &SqlRow, i: usize) -> StoreResult<SqlParam> {
        Ok(SqlParam::from(r.get_opt_f64(i)?))
    }

    fn exec_batched_upsert(
        tx: &SqlTx<'_>,
        insert_prefix: &str,
        cols_per_row: usize,
        conflict_suffix: &str,
        rows: &[SqlRow],
        mut append_row_params: impl FnMut(&SqlRow, &mut Vec<SqlParam>) -> StoreResult<()>,
    ) -> StoreResult<()> {
        if rows.is_empty() {
            return Ok(());
        }
        const BATCH_MAX_PARAMS: usize = 3000;
        let chunk_size = (BATCH_MAX_PARAMS / cols_per_row).max(1);
        for chunk in rows.chunks(chunk_size) {
            let mut params: Vec<SqlParam> = Vec::with_capacity(chunk.len() * cols_per_row);
            let mut values_clauses: Vec<String> = Vec::with_capacity(chunk.len());
            for (row_idx, r) in chunk.iter().enumerate() {
                append_row_params(r, &mut params)?;
                let base = row_idx * cols_per_row;
                let phs: Vec<String> = (1..=cols_per_row)
                    .map(|c| format!("?{}", base + c))
                    .collect();
                values_clauses.push(format!("({})", phs.join(", ")));
            }
            let sql = format!(
                "{insert_prefix} VALUES {} {conflict_suffix}",
                values_clauses.join(", ")
            );
            tx.execute(&sql, &params)?;
        }
        Ok(())
    }

    fn stream_table_chunks(
        src_db: &CivicSqlDb,
        check_sqlite_master: bool,
        select_cols: &str,
        table_name: &str,
        mut handle_chunk: impl FnMut(&[SqlRow]) -> StoreResult<()>,
    ) -> StoreResult<()> {
        if !check_sqlite_master {
            let rows = src_db.query_rows(&format!("SELECT {select_cols} FROM {table_name}"), &[])?;
            return handle_chunk(&rows);
        }
        const PAGE_SIZE: i64 = 20_000;
        let mut last_rowid: i64 = 0;
        loop {
            let sql = format!(
                "SELECT {select_cols}, rowid FROM {table_name} WHERE rowid > ?1 ORDER BY rowid ASC LIMIT {PAGE_SIZE}"
            );
            let rows = src_db.query_rows(&sql, &[SqlParam::from(last_rowid)])?;
            if rows.is_empty() {
                break;
            }
            let page_len = rows.len();
            let rowid_col = rows[0].len() - 1;
            last_rowid = rows[page_len - 1].get_i64(rowid_col)?;
            handle_chunk(&rows)?;
            if (page_len as i64) < PAGE_SIZE {
                break;
            }
        }
        Ok(())
    }

    let src_has_codd = has_table("territory_indicators")?
        && src_db
            .query_opt("SELECT codd_tag FROM territory_indicators LIMIT 1", &[])
            .is_ok();
    if src_has_codd {
        capiba_store::territory_repo::ensure_territory_indicators_codd_tag_db(dst_db)?;
    }
    let dst_has_codd = dst_db
        .query_opt("SELECT codd_tag FROM territory_indicators LIMIT 1", &[])
        .is_ok();

    dst_db.in_transaction(|tx| {
        let mut merged = Vec::new();
        if has_table("policy_domains")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description",
                "policy_domains",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO policy_domains (
                            code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description
                         )",
                        6,
                        "ON CONFLICT(code) DO UPDATE SET
                            popular_label = excluded.popular_label,
                            loa_function_code = excluded.loa_function_code,
                            loa_subfunction_codes = excluded.loa_subfunction_codes,
                            pilot_priority = excluded.pilot_priority,
                            description = excluded.description",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_i64(r, 4)?,
                                p_str(r, 5)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("policy_domains"));
        }
        if has_table("municipalities_catalog")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "ibge_code, name, uf, state_name, region_name, normalized_name,
                 centroid_lat, centroid_lon, updated_at",
                "municipalities_catalog",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO municipalities_catalog (
                            ibge_code, name, uf, state_name, region_name, normalized_name,
                            centroid_lat, centroid_lon, updated_at
                         )",
                        9,
                        "ON CONFLICT(ibge_code) DO UPDATE SET
                            name = excluded.name,
                            uf = excluded.uf,
                            state_name = excluded.state_name,
                            region_name = excluded.region_name,
                            normalized_name = excluded.normalized_name,
                            centroid_lat = COALESCE(excluded.centroid_lat, municipalities_catalog.centroid_lat),
                            centroid_lon = COALESCE(excluded.centroid_lon, municipalities_catalog.centroid_lon),
                            updated_at = excluded.updated_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_str(r, 5)?,
                                p_opt_f64(r, 6)?,
                                p_opt_f64(r, 7)?,
                                p_str(r, 8)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("municipalities_catalog"));
        }
        if has_table("territories")? {
            let terr_cols = "id, parent_id, level, name, ibge_code, geometry_ref,
                             centroid_lat, centroid_lon, metadata_json, created_at";
            stream_table_chunks(src_db, check_sqlite_master, terr_cols, "territories", |rows| {
                exec_batched_upsert(
                    tx,
                    "INSERT INTO territories (
                        id, parent_id, level, name, ibge_code, geometry_ref,
                        centroid_lat, centroid_lon, metadata_json, created_at
                     )",
                    10,
                    "ON CONFLICT(id) DO UPDATE SET
                        level = excluded.level,
                        name = excluded.name,
                        ibge_code = COALESCE(excluded.ibge_code, territories.ibge_code),
                        geometry_ref = COALESCE(excluded.geometry_ref, territories.geometry_ref),
                        centroid_lat = COALESCE(excluded.centroid_lat, territories.centroid_lat),
                        centroid_lon = COALESCE(excluded.centroid_lon, territories.centroid_lon),
                        metadata_json = CASE
                            WHEN territories.metadata_json = '{}' THEN excluded.metadata_json
                            ELSE territories.metadata_json
                        END",
                    rows,
                    |r, p| {
                        p.extend([
                            p_str(r, 0)?,
                            SqlParam::Null,
                            p_str(r, 2)?,
                            p_str(r, 3)?,
                            p_opt_str(r, 4)?,
                            p_opt_str(r, 5)?,
                            p_opt_f64(r, 6)?,
                            p_opt_f64(r, 7)?,
                            p_str(r, 8)?,
                            p_str(r, 9)?,
                        ]);
                        Ok(())
                    },
                )
            })?;
            stream_table_chunks(src_db, check_sqlite_master, "id, parent_id", "territories", |rows| {
                let mut pairs: Vec<(String, String)> = Vec::new();
                for r in rows {
                    if let Some(pid) = r.get_opt_string(1)? {
                        pairs.push((r.get_string(0)?, pid));
                    }
                }
                for chunk in pairs.chunks(1000) {
                    let mut params: Vec<SqlParam> = Vec::with_capacity(chunk.len() * 2);
                    let mut whens: Vec<String> = Vec::with_capacity(chunk.len());
                    let mut in_ids: Vec<String> = Vec::with_capacity(chunk.len());
                    for (idx, (id, pid)) in chunk.iter().enumerate() {
                        let p_id = idx * 2 + 1;
                        let p_pid = idx * 2 + 2;
                        whens.push(format!("WHEN ?{p_id} THEN CAST(?{p_pid} AS TEXT)"));
                        in_ids.push(format!("?{p_id}"));
                        params.push(SqlParam::from(id.as_str()));
                        params.push(SqlParam::from(pid.as_str()));
                    }
                    let sql = format!(
                        "UPDATE territories SET parent_id = COALESCE(CASE id {} END, parent_id) WHERE id IN ({})",
                        whens.join(" "),
                        in_ids.join(", ")
                    );
                    tx.execute(&sql, &params)?;
                }
                Ok(())
            })?;
            merged.push(String::from("territories"));
        }
        if has_table("authority_units")? {
            let channels_sql = merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
            let conflict_sql = format!(
                "ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    branch = excluded.branch,
                    unit_kind = excluded.unit_kind,
                    scope_level = excluded.scope_level,
                    can_receive_direct_dispatch = excluded.can_receive_direct_dispatch,
                    sla_days = excluded.sla_days,
                    policy_domain_code = COALESCE(excluded.policy_domain_code, authority_units.policy_domain_code),
                    official_channels_json = {channels_sql},
                    active = excluded.active"
            );
            let au_cols = "id, parent_unit_id, name, branch, unit_kind, scope_level,
                           can_receive_direct_dispatch, escalation_target_id, sla_days,
                           policy_domain_code, official_channels_json, active, created_at";
            stream_table_chunks(src_db, check_sqlite_master, au_cols, "authority_units", |rows| {
                exec_batched_upsert(
                    tx,
                    "INSERT INTO authority_units (
                        id, parent_unit_id, name, branch, unit_kind, scope_level,
                        can_receive_direct_dispatch, escalation_target_id, sla_days,
                        policy_domain_code, official_channels_json, active, created_at
                     )",
                    13,
                    &conflict_sql,
                    rows,
                    |r, p| {
                        p.extend([
                            p_str(r, 0)?,
                            SqlParam::Null,
                            p_str(r, 2)?,
                            p_str(r, 3)?,
                            p_str(r, 4)?,
                            p_str(r, 5)?,
                            p_i64(r, 6)?,
                            SqlParam::Null,
                            p_i64(r, 8)?,
                            p_opt_str(r, 9)?,
                            p_str(r, 10)?,
                            p_i64(r, 11)?,
                            p_str(r, 12)?,
                        ]);
                        Ok(())
                    },
                )
            })?;
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, parent_unit_id, escalation_target_id",
                "authority_units",
                |rows| {
                    let mut updates: Vec<(String, Option<String>, Option<String>)> = Vec::new();
                    for r in rows {
                        let p_uid = r.get_opt_string(1)?;
                        let esc = r.get_opt_string(2)?;
                        if p_uid.is_some() || esc.is_some() {
                            updates.push((r.get_string(0)?, p_uid, esc));
                        }
                    }
                    for chunk in updates.chunks(800) {
                        let mut params: Vec<SqlParam> = Vec::with_capacity(chunk.len() * 3);
                        let mut when_parent: Vec<String> = Vec::with_capacity(chunk.len());
                        let mut when_esc: Vec<String> = Vec::with_capacity(chunk.len());
                        let mut in_ids: Vec<String> = Vec::with_capacity(chunk.len());
                        for (idx, (id, p_uid, esc)) in chunk.iter().enumerate() {
                            let p_id = idx * 3 + 1;
                            let p_puid = idx * 3 + 2;
                            let p_esc = idx * 3 + 3;
                            when_parent.push(format!("WHEN ?{p_id} THEN CAST(?{p_puid} AS TEXT)"));
                            when_esc.push(format!("WHEN ?{p_id} THEN CAST(?{p_esc} AS TEXT)"));
                            in_ids.push(format!("?{p_id}"));
                            params.push(SqlParam::from(id.as_str()));
                            params.push(SqlParam::from(p_uid.as_deref()));
                            params.push(SqlParam::from(esc.as_deref()));
                        }
                        let sql = format!(
                            "UPDATE authority_units
                             SET parent_unit_id = COALESCE(CASE id {} END, parent_unit_id),
                                 escalation_target_id = COALESCE(CASE id {} END, escalation_target_id)
                             WHERE id IN ({})",
                            when_parent.join(" "),
                            when_esc.join(" "),
                            in_ids.join(", ")
                        );
                        tx.execute(&sql, &params)?;
                    }
                    Ok(())
                },
            )?;
            merged.push(String::from("authority_units"));
        }
        if has_table("authority_territories")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "authority_unit_id, territory_id, coverage_role",
                "authority_territories",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)",
                        3,
                        "ON CONFLICT DO NOTHING",
                        rows,
                        |r, p| {
                            p.extend([p_str(r, 0)?, p_str(r, 1)?, p_str(r, 2)?]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("authority_territories"));
        }
        if has_table("mandates")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, authority_unit_id, legislative_house_id, holder_name, role_title,
                 tse_candidate_sq, party_acronym, term_start, term_end, status,
                 election_year, term_status, public_source_url, created_at",
                "mandates",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO mandates (
                            id, authority_unit_id, legislative_house_id, holder_name, role_title,
                            tse_candidate_sq, party_acronym, term_start, term_end, status,
                            election_year, term_status, public_source_url, created_at
                         )",
                        14,
                        "ON CONFLICT(id) DO UPDATE SET
                            authority_unit_id = excluded.authority_unit_id,
                            legislative_house_id = excluded.legislative_house_id,
                            holder_name = excluded.holder_name,
                            role_title = excluded.role_title,
                            tse_candidate_sq = COALESCE(excluded.tse_candidate_sq, mandates.tse_candidate_sq),
                            party_acronym = COALESCE(excluded.party_acronym, mandates.party_acronym),
                            term_start = excluded.term_start,
                            term_end = excluded.term_end,
                            status = excluded.status,
                            election_year = COALESCE(excluded.election_year, mandates.election_year),
                            term_status = excluded.term_status,
                            public_source_url = COALESCE(excluded.public_source_url, mandates.public_source_url)",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_opt_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_opt_str(r, 5)?,
                                p_opt_str(r, 6)?,
                                p_str(r, 7)?,
                                p_opt_str(r, 8)?,
                                p_str(r, 9)?,
                                p_opt_i64(r, 10)?,
                                p_str(r, 11)?,
                                p_opt_str(r, 12)?,
                                p_str(r, 13)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("mandates"));
        }
        if has_table("mandate_territory_votes")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name",
                "mandate_territory_votes",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO mandate_territory_votes (
                            mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
                         )",
                        6,
                        "ON CONFLICT(mandate_id, territory_id, election_year) DO UPDATE SET
                            nominal_votes = excluded.nominal_votes,
                            vote_share_ppm = excluded.vote_share_ppm,
                            source_name = excluded.source_name",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_i64(r, 2)?,
                                p_i64(r, 3)?,
                                p_i64(r, 4)?,
                                p_str(r, 5)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("mandate_territory_votes"));
        }
        if has_table("competence_routing_rules")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind,
                 target_scope_level, authority_unit_id, raci_role, activation_stage,
                 include_top_k_legislators, notes",
                "competence_routing_rules",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO competence_routing_rules (
                            id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind,
                            target_scope_level, authority_unit_id, raci_role, activation_stage,
                            include_top_k_legislators, notes
                         )",
                        11,
                        "ON CONFLICT(id) DO UPDATE SET
                            policy_domain_code = excluded.policy_domain_code,
                            demand_nature = excluded.demand_nature,
                            federative_sphere = excluded.federative_sphere,
                            target_unit_kind = excluded.target_unit_kind,
                            target_scope_level = excluded.target_scope_level,
                            authority_unit_id = excluded.authority_unit_id,
                            raci_role = excluded.raci_role,
                            activation_stage = excluded.activation_stage,
                            include_top_k_legislators = excluded.include_top_k_legislators,
                            notes = excluded.notes",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_str(r, 5)?,
                                p_str(r, 6)?,
                                p_str(r, 7)?,
                                p_i64(r, 8)?,
                                p_i64(r, 9)?,
                                p_str(r, 10)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("competence_routing_rules"));
        }
        if has_table("territory_indicators")? {
            if src_has_codd && dst_has_codd {
                stream_table_chunks(
                    src_db,
                    check_sqlite_master,
                    "territory_id, metric_key, metric_value_x10000, unit,
                     reference_year, source_name, source_url, COALESCE(is_provisional, 0),
                     reference_period, COALESCE(codd_tag, 0), updated_at",
                    "territory_indicators",
                    |rows| {
                        exec_batched_upsert(
                            tx,
                            "INSERT INTO territory_indicators (
                                territory_id, metric_key, metric_value_x10000, unit,
                                reference_year, source_name, source_url, is_provisional,
                                reference_period, codd_tag, updated_at
                             )",
                            11,
                            "ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                                metric_value_x10000 = excluded.metric_value_x10000,
                                unit = excluded.unit,
                                source_url = COALESCE(excluded.source_url, territory_indicators.source_url),
                                is_provisional = excluded.is_provisional,
                                reference_period = COALESCE(excluded.reference_period, territory_indicators.reference_period),
                                codd_tag = excluded.codd_tag,
                                updated_at = excluded.updated_at",
                            rows,
                            |r, p| {
                                p.extend([
                                    p_str(r, 0)?,
                                    p_str(r, 1)?,
                                    p_i64(r, 2)?,
                                    p_str(r, 3)?,
                                    p_i64(r, 4)?,
                                    p_str(r, 5)?,
                                    p_opt_str(r, 6)?,
                                    p_i64(r, 7)?,
                                    p_opt_str(r, 8)?,
                                    p_i64(r, 9)?,
                                    p_str(r, 10)?,
                                ]);
                                Ok(())
                            },
                        )
                    },
                )?;
            } else {
                stream_table_chunks(
                    src_db,
                    check_sqlite_master,
                    "territory_id, metric_key, metric_value_x10000, unit,
                     reference_year, source_name, source_url, COALESCE(is_provisional, 0),
                     reference_period, updated_at",
                    "territory_indicators",
                    |rows| {
                        exec_batched_upsert(
                            tx,
                            "INSERT INTO territory_indicators (
                                territory_id, metric_key, metric_value_x10000, unit,
                                reference_year, source_name, source_url, is_provisional,
                                reference_period, updated_at
                             )",
                            10,
                            "ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                                metric_value_x10000 = excluded.metric_value_x10000,
                                unit = excluded.unit,
                                source_url = COALESCE(excluded.source_url, territory_indicators.source_url),
                                is_provisional = excluded.is_provisional,
                                reference_period = COALESCE(excluded.reference_period, territory_indicators.reference_period),
                                updated_at = excluded.updated_at",
                            rows,
                            |r, p| {
                                p.extend([
                                    p_str(r, 0)?,
                                    p_str(r, 1)?,
                                    p_i64(r, 2)?,
                                    p_str(r, 3)?,
                                    p_i64(r, 4)?,
                                    p_str(r, 5)?,
                                    p_opt_str(r, 6)?,
                                    p_i64(r, 7)?,
                                    p_opt_str(r, 8)?,
                                    p_str(r, 9)?,
                                ]);
                                Ok(())
                            },
                        )
                    },
                )?;
            }
            merged.push(String::from("territory_indicators"));
        }
        if has_table("public_facilities")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, territory_id, facility_type, managing_sphere, policy_domain_code,
                 managing_authority_id, name, address, lat, lon, source_name,
                 external_id, metadata_json, updated_at",
                "public_facilities",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO public_facilities (
                            id, territory_id, facility_type, managing_sphere, policy_domain_code,
                            managing_authority_id, name, address, lat, lon, source_name,
                            external_id, metadata_json, updated_at
                         )",
                        14,
                        "ON CONFLICT(id) DO UPDATE SET
                            territory_id = excluded.territory_id,
                            facility_type = excluded.facility_type,
                            managing_sphere = excluded.managing_sphere,
                            policy_domain_code = COALESCE(excluded.policy_domain_code, public_facilities.policy_domain_code),
                            managing_authority_id = COALESCE(excluded.managing_authority_id, public_facilities.managing_authority_id),
                            name = excluded.name,
                            address = COALESCE(excluded.address, public_facilities.address),
                            lat = COALESCE(excluded.lat, public_facilities.lat),
                            lon = COALESCE(excluded.lon, public_facilities.lon),
                            source_name = excluded.source_name,
                            external_id = COALESCE(excluded.external_id, public_facilities.external_id),
                            metadata_json = excluded.metadata_json,
                            updated_at = excluded.updated_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_opt_str(r, 4)?,
                                p_opt_str(r, 5)?,
                                p_str(r, 6)?,
                                p_opt_str(r, 7)?,
                                p_opt_f64(r, 8)?,
                                p_opt_f64(r, 9)?,
                                p_str(r, 10)?,
                                p_opt_str(r, 11)?,
                                p_str(r, 12)?,
                                p_str(r, 13)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("public_facilities"));
        }
        if has_table("community_orgs")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, name, territory_id, org_type, verification_status,
                 public_key_pem, contact_public_json, created_at",
                "community_orgs",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO community_orgs (
                            id, name, territory_id, org_type, verification_status,
                            public_key_pem, contact_public_json, created_at
                         )",
                        8,
                        "ON CONFLICT DO NOTHING",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_opt_str(r, 5)?,
                                p_str(r, 6)?,
                                p_str(r, 7)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("community_orgs"));
        }
        if has_table("contractors")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at",
                "contractors",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO contractors (
                            id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                         )",
                        7,
                        "ON CONFLICT DO NOTHING",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_opt_str(r, 3)?,
                                p_str(r, 4)?,
                                p_str(r, 5)?,
                                p_str(r, 6)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("contractors"));
        }
        if has_table("contractor_partners_qsa")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "contractor_id, partner_name, partner_doc_hash,
                 role_description, reference_year, source_name",
                "contractor_partners_qsa",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO contractor_partners_qsa (
                            contractor_id, partner_name, partner_doc_hash,
                            role_description, reference_year, source_name
                         )",
                        6,
                        "ON CONFLICT DO NOTHING",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_opt_str(r, 3)?,
                                p_i64(r, 4)?,
                                p_str(r, 5)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("contractor_partners_qsa"));
        }
        if has_table("public_contracts")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, contract_number, contractor_id, authority_unit_id, territory_id,
                 policy_domain_code, object_summary, initial_value_cents,
                 amendments_value_cents, paid_value_cents, start_date, end_date,
                 status, source_name, source_url, updated_at",
                "public_contracts",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO public_contracts (
                            id, contract_number, contractor_id, authority_unit_id, territory_id,
                            policy_domain_code, object_summary, initial_value_cents,
                            amendments_value_cents, paid_value_cents, start_date, end_date,
                            status, source_name, source_url, updated_at
                         )",
                        16,
                        "ON CONFLICT(id) DO UPDATE SET
                            contract_number = excluded.contract_number,
                            object_summary = excluded.object_summary,
                            initial_value_cents = excluded.initial_value_cents,
                            amendments_value_cents = excluded.amendments_value_cents,
                            paid_value_cents = excluded.paid_value_cents,
                            end_date = COALESCE(excluded.end_date, public_contracts.end_date),
                            status = excluded.status,
                            source_name = excluded.source_name,
                            source_url = COALESCE(excluded.source_url, public_contracts.source_url),
                            updated_at = excluded.updated_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_str(r, 5)?,
                                p_str(r, 6)?,
                                p_i64(r, 7)?,
                                p_i64(r, 8)?,
                                p_i64(r, 9)?,
                                p_str(r, 10)?,
                                p_opt_str(r, 11)?,
                                p_str(r, 12)?,
                                p_str(r, 13)?,
                                p_opt_str(r, 14)?,
                                p_str(r, 15)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("public_contracts"));
        }
        if has_table("contract_facilities")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "contract_id, facility_id",
                "contract_facilities",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO contract_facilities (contract_id, facility_id)",
                        2,
                        "ON CONFLICT DO NOTHING",
                        rows,
                        |r, p| {
                            p.extend([p_str(r, 0)?, p_str(r, 1)?]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("contract_facilities"));
        }
        if has_table("budget_execution_loa")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                 loa_function_code, authorized_cents, committed_cents,
                 liquidated_cents, paid_cents, source_name, source_url, updated_at",
                "budget_execution_loa",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO budget_execution_loa (
                            territory_id, authority_unit_id, policy_domain_code, fiscal_year,
                            loa_function_code, authorized_cents, committed_cents,
                            liquidated_cents, paid_cents, source_name, source_url, updated_at
                         )",
                        12,
                        "ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
                            authority_unit_id = COALESCE(excluded.authority_unit_id, budget_execution_loa.authority_unit_id),
                            loa_function_code = excluded.loa_function_code,
                            authorized_cents = excluded.authorized_cents,
                            committed_cents = excluded.committed_cents,
                            liquidated_cents = excluded.liquidated_cents,
                            paid_cents = excluded.paid_cents,
                            source_url = COALESCE(excluded.source_url, budget_execution_loa.source_url),
                            updated_at = excluded.updated_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_opt_str(r, 1)?,
                                p_str(r, 2)?,
                                p_i64(r, 3)?,
                                p_str(r, 4)?,
                                p_i64(r, 5)?,
                                p_i64(r, 6)?,
                                p_i64(r, 7)?,
                                p_i64(r, 8)?,
                                p_str(r, 9)?,
                                p_opt_str(r, 10)?,
                                p_str(r, 11)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("budget_execution_loa"));
        }
        if has_table("parliamentary_amendments")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "id, mandate_id, territory_id, policy_domain_code, facility_id,
                 fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at",
                "parliamentary_amendments",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO parliamentary_amendments (
                            id, mandate_id, territory_id, policy_domain_code, facility_id,
                            fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
                         )",
                        11,
                        "ON CONFLICT(id) DO UPDATE SET
                            allocated_cents = excluded.allocated_cents,
                            paid_cents = excluded.paid_cents,
                            purpose = excluded.purpose,
                            source_name = excluded.source_name,
                            updated_at = excluded.updated_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_opt_str(r, 4)?,
                                p_i64(r, 5)?,
                                p_i64(r, 6)?,
                                p_i64(r, 7)?,
                                p_str(r, 8)?,
                                p_str(r, 9)?,
                                p_str(r, 10)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("parliamentary_amendments"));
        }
        if has_table("territory_data_provenance")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "territory_id, axis_code, source_code, source_label, status,
                 reference_year, records_count, source_url, payload_sha256, detail, checked_at",
                "territory_data_provenance",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO territory_data_provenance (
                            territory_id, axis_code, source_code, source_label, status,
                            reference_year, records_count, source_url, payload_sha256, detail, checked_at
                         )",
                        11,
                        "ON CONFLICT(territory_id, source_code) DO UPDATE SET
                            axis_code = excluded.axis_code,
                            source_label = excluded.source_label,
                            status = excluded.status,
                            reference_year = excluded.reference_year,
                            records_count = excluded.records_count,
                            source_url = COALESCE(excluded.source_url, territory_data_provenance.source_url),
                            payload_sha256 = COALESCE(excluded.payload_sha256, territory_data_provenance.payload_sha256),
                            detail = excluded.detail,
                            checked_at = excluded.checked_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_str(r, 3)?,
                                p_str(r, 4)?,
                                p_opt_i64(r, 5)?,
                                p_i64(r, 6)?,
                                p_opt_str(r, 7)?,
                                p_opt_str(r, 8)?,
                                p_str(r, 9)?,
                                p_str(r, 10)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("territory_data_provenance"));
        }
        if has_table("territory_stoch_snapshots")? {
            stream_table_chunks(
                src_db,
                check_sqlite_master,
                "territory_id, territory_name, territory_level, uf_code,
                 level1_packed_byte, reputation_verdict, leontief_floor_ppm,
                 official_score_ppm, s_epi_ppm, s_vital_ppm, s_gov_ppm,
                 v_struct_ppm, v_op_ppm, critical_vital_alert,
                 opacity_alert, blind_spot_warning, computed_at",
                "territory_stoch_snapshots",
                |rows| {
                    exec_batched_upsert(
                        tx,
                        "INSERT INTO territory_stoch_snapshots (
                            territory_id, territory_name, territory_level, uf_code,
                            level1_packed_byte, reputation_verdict, leontief_floor_ppm,
                            official_score_ppm, s_epi_ppm, s_vital_ppm, s_gov_ppm,
                            v_struct_ppm, v_op_ppm, critical_vital_alert,
                            opacity_alert, blind_spot_warning, computed_at
                         )",
                        17,
                        "ON CONFLICT(territory_id) DO UPDATE SET
                            territory_name = excluded.territory_name,
                            territory_level = excluded.territory_level,
                            uf_code = excluded.uf_code,
                            level1_packed_byte = excluded.level1_packed_byte,
                            reputation_verdict = excluded.reputation_verdict,
                            leontief_floor_ppm = excluded.leontief_floor_ppm,
                            official_score_ppm = excluded.official_score_ppm,
                            s_epi_ppm = excluded.s_epi_ppm,
                            s_vital_ppm = excluded.s_vital_ppm,
                            s_gov_ppm = excluded.s_gov_ppm,
                            v_struct_ppm = excluded.v_struct_ppm,
                            v_op_ppm = excluded.v_op_ppm,
                            critical_vital_alert = excluded.critical_vital_alert,
                            opacity_alert = excluded.opacity_alert,
                            blind_spot_warning = excluded.blind_spot_warning,
                            computed_at = excluded.computed_at",
                        rows,
                        |r, p| {
                            p.extend([
                                p_str(r, 0)?,
                                p_str(r, 1)?,
                                p_str(r, 2)?,
                                p_opt_str(r, 3)?,
                                p_i64(r, 4)?,
                                p_str(r, 5)?,
                                p_opt_i64(r, 6)?,
                                p_opt_i64(r, 7)?,
                                p_opt_i64(r, 8)?,
                                p_opt_i64(r, 9)?,
                                p_opt_i64(r, 10)?,
                                p_opt_i64(r, 11)?,
                                p_opt_i64(r, 12)?,
                                p_i64(r, 13)?,
                                p_i64(r, 14)?,
                                p_i64(r, 15)?,
                                p_str(r, 16)?,
                            ]);
                            Ok(())
                        },
                    )
                },
            )?;
            merged.push(String::from("territory_stoch_snapshots"));
        }
        Ok(merged)
    })
}

#[cfg(feature = "sqlite")]
const CORPUS_EXPORT_TABLES: &[&str] = &[
    "policy_domains",
    "municipalities_catalog",
    "territories",
    "authority_units",
    "authority_territories",
    "mandates",
    "mandate_territory_votes",
    "competence_routing_rules",
    "territory_indicators",
    "public_facilities",
    "community_orgs",
    "contractors",
    "contractor_partners_qsa",
    "public_contracts",
    "contract_facilities",
    "budget_execution_loa",
    "parliamentary_amendments",
    "territory_data_provenance",
    "territory_stoch_snapshots",
];

#[cfg(feature = "sqlite")]
fn sanitize_exported_corpus_sqlite(snapshot_path: &Path) -> StoreResult<()> {
    let conn = capiba_store::db::open_connection(snapshot_path)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for tbl in tables {
        if !CORPUS_EXPORT_TABLES.contains(&tbl.as_str()) {
            let safe_tbl = capiba_store::db::validate_sql_identifier(&tbl)?;
            let escaped = safe_tbl.replace('"', "\"\"");
            let triggers: Vec<String> = {
                let mut tstmt = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?1",
                )?;
                tstmt
                    .query_map([safe_tbl], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            for trg in triggers {
                let safe_trg = capiba_store::db::validate_sql_identifier(&trg)?;
                let trg_escaped = safe_trg.replace('"', "\"\"");
                conn.execute_batch(&format!("DROP TRIGGER IF EXISTS \"{trg_escaped}\";"))?;
            }
            conn.execute_batch(&format!("DELETE FROM \"{escaped}\";"))?;
        }
    }
    capiba_store::db::init_schema(&conn)?;
    conn.execute_batch("PRAGMA foreign_keys = ON; VACUUM;")?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn export_corpus_sqlite_snapshot_from_db(src_db: &CivicSqlDb, dst_sqlite: &Path) -> StoreResult<()> {
    let dst_db = CivicSqlDb::open_sqlite(dst_sqlite)?;
    dst_db.init_schema()?;
    let _ = copy_corpus_tables_between_dbs(src_db, &dst_db, false)?;
    Ok(())
}

/// Verifica manifesto SHA-256 (e assinatura PQC se presente), extrai `static/**/*.geojson`
/// atomicamente e aplica merge das tabelas ETL em `db_path` preservando runtime e
/// `official_channels_json`.
#[cfg(feature = "sqlite")]
pub fn apply_corpus_bundle(
    db_path: &Path,
    static_dir: &Path,
    in_dir: &Path,
    trusted_signer_pks: &[HybridPublicKeyInfo],
) -> StoreResult<CorpusBundleApplyReport> {
    let temp_db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(temp_db_dir).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao criar {}: {e}", temp_db_dir.display()))
    })?;
    let db = CivicSqlDb::open_sqlite(db_path)?;
    apply_corpus_bundle_db(
        &db,
        &db_path.display().to_string(),
        temp_db_dir,
        static_dir,
        in_dir,
        trusted_signer_pks,
    )
}

/// Versão dual-SQL de [`apply_corpus_bundle`] operando sobre [`CivicSqlDb`] (SQLite ou PostgreSQL).
#[cfg(not(feature = "sqlite"))]
pub fn apply_corpus_bundle_db(
    _db: &CivicSqlDb,
    _db_label: &str,
    _staging_dir: &Path,
    _static_dir: &Path,
    _in_dir: &Path,
    _trusted_signer_pks: &[HybridPublicKeyInfo],
) -> StoreResult<CorpusBundleApplyReport> {
    Err(StoreError::BadRequest(String::from(
        "Aplicação de corpus-bundle (.db) requer compilação com `--features sqlite`.",
    )))
}

#[cfg(feature = "sqlite")]
pub fn apply_corpus_bundle_db(
    db: &CivicSqlDb,
    db_label: &str,
    staging_dir: &Path,
    static_dir: &Path,
    in_dir: &Path,
    trusted_signer_pks: &[HybridPublicKeyInfo],
) -> StoreResult<CorpusBundleApplyReport> {
    let manifest_path = in_dir.join(CORPUS_MANIFEST_FILENAME);
    if !manifest_path.exists() {
        return Err(StoreError::NotFound(format!(
            "Manifesto não encontrado: {}",
            manifest_path.display()
        )));
    }
    let manifest_bytes = fs::read(&manifest_path).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao ler {}: {e}", manifest_path.display()))
    })?;
    let manifest: CorpusManifest = serde_json::from_slice(&manifest_bytes)?;

    let bundle_path = in_dir.join(&manifest.bundle_filename);
    if !bundle_path.exists() {
        return Err(StoreError::NotFound(format!(
            "Pacote ZIP não encontrado: {}",
            bundle_path.display()
        )));
    }

    let actual_bundle_sha = sha256_file(&bundle_path)?;
    if !actual_bundle_sha.eq_ignore_ascii_case(&manifest.bundle_sha256) {
        return Err(StoreError::Crypto(format!(
            "SHA-256 do pacote corpus divergente: esperado {}, obtido {actual_bundle_sha}.",
            manifest.bundle_sha256
        )));
    }

    let mut signature_verified = false;
    if let Some(ref sig) = manifest.signature {
        let Some(ref signer_pk) = manifest.signer_public_key else {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from(
                    "Manifesto assinado sem signer_public_key.",
                ),
            });
        };
        if !trusted_signer_pks.is_empty()
            && !trusted_signer_pks.iter().any(|tp| {
                tp.key_fingerprint_sha256
                    .eq_ignore_ascii_case(&signer_pk.key_fingerprint_sha256)
                    && tp.ed25519_public_key_hex == signer_pk.ed25519_public_key_hex
                    && tp.ml_dsa_65_public_key_hex == signer_pk.ml_dsa_65_public_key_hex
            })
        {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Chave pública assinante do corpus não consta nas chaves confiáveis.",
                ),
            });
        }
        let msg = manifest_signing_message(&manifest);
        if !verify_with_public_key(signer_pk, msg.as_bytes(), sig) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura PQC do corpus-manifest.json inválida."),
            });
        }
        signature_verified = true;
    } else if !trusted_signer_pks.is_empty() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Manifesto de corpus sem assinatura PQC obrigatória."),
        });
    }

    let db_entry = manifest
        .files
        .iter()
        .find(|f| f.archive_path == CORPUS_DB_ARCHIVE_PATH)
        .ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "corpus-manifest.json não lista capiba_brasil.db.",
            ))
        })?;
    if !db_entry.sha256.eq_ignore_ascii_case(&manifest.db_sha256) {
        return Err(StoreError::Crypto(String::from(
            "db_sha256 inconsistente no corpus-manifest.json.",
        )));
    }

    let zf = File::open(&bundle_path).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", bundle_path.display()))
    })?;
    let mut archive = crate::common::zip::open_zip_archive(zf, "corpus")?;

    let pid = std::process::id();
    fs::create_dir_all(staging_dir).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao criar {}: {e}", staging_dir.display()))
    })?;
    let temp_bundle_db = staging_dir.join(format!(".capiba_bundle_apply_{pid}.db"));

    let mut extracted_geojson = 0_usize;
    let mut seen_paths = BTreeSet::new();

    let extract_res = (|| -> StoreResult<()> {
        {
            let mut db_zip = archive.by_name(CORPUS_DB_ARCHIVE_PATH).map_err(|_| {
                StoreError::BadRequest(String::from(
                    "capiba_brasil.db ausente em corpus-bundle.zip.",
                ))
            })?;
            extract_and_verify_entry(
                &mut db_zip,
                &temp_bundle_db,
                &db_entry.sha256,
                db_entry.size_bytes,
            )?;
            seen_paths.insert(String::from(CORPUS_DB_ARCHIVE_PATH));
        }

        for entry_meta in &manifest.files {
            if entry_meta.archive_path == CORPUS_DB_ARCHIVE_PATH {
                continue;
            }
            if !seen_paths.insert(entry_meta.archive_path.clone()) {
                return Err(StoreError::BadRequest(format!(
                    "Entrada duplicada no manifesto: '{}'",
                    entry_meta.archive_path
                )));
            }
            let rel_path = validate_safe_static_rel_path(&entry_meta.archive_path)?;
            let dest = static_dir.join(rel_path);
            let mut zentry = archive.by_name(&entry_meta.archive_path).map_err(|_| {
                StoreError::BadRequest(format!(
                    "Arquivo listado no manifesto ausente no ZIP: '{}'",
                    entry_meta.archive_path
                ))
            })?;
            extract_and_verify_entry(
                &mut zentry,
                &dest,
                &entry_meta.sha256,
                entry_meta.size_bytes,
            )?;
            extracted_geojson += 1;
        }
        Ok(())
    })();

    if let Err(err) = extract_res {
        let _ = fs::remove_file(&temp_bundle_db);
        return Err(err);
    }

    db.init_schema()?;
    let merge_res = if db.is_postgres() {
        let src_db = CivicSqlDb::open_sqlite_readonly(&temp_bundle_db)?;
        copy_corpus_tables_between_dbs(&src_db, db, true)
    } else {
        db.with_sqlite_conn(|conn| merge_bundle_tables(conn, &temp_bundle_db))
    };
    let _ = fs::remove_file(&temp_bundle_db);
    let tables_merged = merge_res?;

    Ok(CorpusBundleApplyReport {
        in_dir: in_dir.display().to_string(),
        db_path: String::from(db_label),
        static_dir: static_dir.display().to_string(),
        bundle_sha256: actual_bundle_sha,
        geojson_extracted: extracted_geojson,
        tables_merged,
        signature_verified,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use serde_json::{Value, json};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "capiba-corpus-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir tmp");
        dir
    }

    #[test]
    fn export_and_apply_corpus_bundle_preserves_runtime_and_merges_channels() {
        let root = unique_tmp_dir("roundtrip");
        let src_db = root.join("src/capiba_brasil.db");
        let src_static = root.join("src/static");
        let bundle_dir = root.join("bundle");
        let dst_db = root.join("dst/capiba_brasil.db");
        let dst_static = root.join("dst/static");

        fs::create_dir_all(src_static.join("states")).expect("mkdir states");
        fs::write(
            src_static.join("states/br-pe.geojson"),
            r#"{"type":"FeatureCollection","features":[]}"#,
        )
        .expect("write geojson");

        {
            let conn = open_connection(&src_db).expect("open src");
            init_schema(&conn).expect("init src");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00+00:00'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                    ('sec-pe', 'Secretaria PE', 'executive', 'secretariat_or_ministry', 'state', 1, 15, '{\"portal\":\"https://pe.gov.br\"}', 1, '2026-01-01T00:00:00+00:00');
                 INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at) VALUES
                    ('c-1', '11.222.333/0001-81', 'Empresa Teste', 'RFB', '2026-01-01T00:00:00+00:00');
                 INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name) VALUES
                    ('c-1', 'SOCIO A', 'hash-a', 'Sócio', 2026, 'RFB');",
            )
            .expect("seed src");
        }

        let seed = "corpus-signing-seed-test";
        let exp = export_corpus_bundle(&src_db, &src_static, &bundle_dir, Some(seed))
            .expect("export bundle");
        assert_eq!(exp.geojson_count, 1);
        assert!(exp.signed_pqc);
        assert!(bundle_dir.join(CORPUS_BUNDLE_FILENAME).exists());
        assert!(bundle_dir.join(CORPUS_MANIFEST_FILENAME).exists());

        // Seed destination DB with runtime signal + runtime official_channels_json key
        {
            let conn = open_connection(&dst_db).expect("open dst");
            init_schema(&conn).expect("init dst");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00+00:00'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                    ('sec-pe', 'Secretaria PE', 'executive', 'secretariat_or_ministry', 'state', 1, 15, '{\"falabr\":\"https://falabr.cgu.gov.br\",\"verified_by_org\":\"org-local\"}', 1, '2026-01-01T00:00:00+00:00');
                 INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, severity, summary,
                    reporter_pseudonym_hash, trust_tier, algedonic_score_x100, created_at, updated_at
                 ) VALUES (
                    'sig-runtime-1', 'CAP-2026-AABBCCDDEEFF', 'br-pe', 'educacao',
                    'service_or_infrastructure_gap', 'state', 'sec-pe', 4,
                    'Sinal vivo preservado durante merge de corpus', 'rep-1',
                    'logged', 400, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
                 );",
            )
            .expect("seed dst runtime");
        }

        let kp = HybridKeypair::from_seed_material(seed).expect("kp");
        let applied = apply_corpus_bundle(&dst_db, &dst_static, &bundle_dir, &[kp.public_key_info()])
            .expect("apply bundle");
        assert!(applied.signature_verified);
        assert_eq!(applied.geojson_extracted, 1);
        assert!(dst_static.join("states/br-pe.geojson").exists());

        let dst_conn = open_connection(&dst_db).expect("reopen dst");
        let channels_raw: String = dst_conn
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = 'sec-pe'",
                [],
                |r| r.get(0),
            )
            .expect("channels");
        let ch_val: Value = serde_json::from_str(&channels_raw).expect("json");
        assert_eq!(ch_val["portal"], "https://pe.gov.br");
        assert_eq!(ch_val["falabr"], "https://falabr.cgu.gov.br");
        assert_eq!(ch_val["verified_by_org"], "org-local");

        let sig_count: i64 = dst_conn
            .query_row(
                "SELECT COUNT(*) FROM algedonic_signals WHERE id = 'sig-runtime-1'",
                [],
                |r| r.get(0),
            )
            .expect("runtime signal count");
        assert_eq!(sig_count, 1);

        let qsa_count: i64 = dst_conn
            .query_row(
                "SELECT COUNT(*) FROM contractor_partners_qsa WHERE contractor_id = 'c-1'",
                [],
                |r| r.get(0),
            )
            .expect("qsa count");
        assert_eq!(qsa_count, 1);

        // Tampered bundle zip must fail SHA-256 verification
        fs::write(bundle_dir.join(CORPUS_BUNDLE_FILENAME), b"corrupted").expect("tamper zip");
        let err = apply_corpus_bundle(&dst_db, &dst_static, &bundle_dir, &[kp.public_key_info()])
            .expect_err("tampered bundle must fail");
        assert!(matches!(err, StoreError::Crypto(_)));

        // Suppress unused json warning if needed
        let _ = json!({});
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_corpus_bundle_excludes_runtime_signals_and_pii_tables() {
        let root = unique_tmp_dir("sanitize");
        let src_db = root.join("src.db");
        let src_static = root.join("src_static");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&src_static).expect("mkdir static");

        {
            let conn = open_connection(&src_db).expect("open src");
            init_schema(&conn).expect("init src");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00+00:00'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                    ('sec-pe', 'Secretaria PE', 'executive', 'secretariat_or_ministry', 'state', 1, 15, '{}', 1, '2026-01-01T00:00:00+00:00');
                 INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, source_name, metadata_json, updated_at) VALUES
                    ('fac-secret-1', 'br-pe', 'school', 'state', 'Escola Teste', 'INEP', '{}', '2026-01-01T00:00:00+00:00');
                 INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, severity, summary,
                    reporter_pseudonym_hash, trust_tier, algedonic_score_x100, created_at, updated_at
                 ) VALUES (
                    'sig-pii-leak', 'CAP-2026-112233445566', 'br-pe', 'fac-secret-1', 'educacao',
                    'service_or_infrastructure_gap', 'state', 'sec-pe', 5,
                    'Denúncia sensível não deve vazar no corpus', 'sensitive-reporter-hash-999',
                    'logged', 500, '2026-04-05T14:23:11+00:00', '2026-04-05T14:23:11+00:00'
                 );
                 CREATE TABLE IF NOT EXISTS citizen_accounts (
                    id TEXT PRIMARY KEY,
                    email_hash TEXT,
                    password_hash TEXT,
                    pseudonym_salt TEXT,
                    display_label TEXT,
                    created_at TEXT
                 );
                 INSERT INTO citizen_accounts (id, email_hash, password_hash, pseudonym_salt, display_label, created_at) VALUES
                    ('cit-1', 'email-hash-1', 'argon2-hash-1', 'salt-1', 'Cidadão 1', '2026-04-05T14:23:11+00:00');",
            )
            .expect("seed src with runtime pii");
        }

        export_corpus_bundle(&src_db, &src_static, &bundle_dir, None).expect("export bundle");

        let zip_file = File::open(bundle_dir.join(CORPUS_BUNDLE_FILENAME)).expect("open zip");
        let mut archive = zip::ZipArchive::new(zip_file).expect("zip archive");
        let mut db_entry = archive.by_name(CORPUS_DB_ARCHIVE_PATH).expect("db entry");
        let extracted_db = root.join("extracted.db");
        let mut out_f = File::create(&extracted_db).expect("create extracted");
        std::io::copy(&mut db_entry, &mut out_f).expect("copy db");

        let exp_conn = open_connection(&extracted_db).expect("open extracted");
        let sig_count: i64 = exp_conn
            .query_row("SELECT COUNT(*) FROM algedonic_signals", [], |r| r.get(0))
            .expect("count signals");
        let cit_count: i64 = exp_conn
            .query_row("SELECT COUNT(*) FROM citizen_accounts", [], |r| r.get(0))
            .expect("count citizens");
        let fac_count: i64 = exp_conn
            .query_row("SELECT COUNT(*) FROM public_facilities", [], |r| r.get(0))
            .expect("count facilities");
        assert_eq!(sig_count, 0, "runtime algedonic_signals must be stripped from corpus bundle");
        assert_eq!(cit_count, 0, "citizen_accounts must be stripped from corpus bundle");
        assert_eq!(fac_count, 1, "curated public_facilities must be preserved");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_corpus_bundle_preserves_provisional_reference_period_and_codd_tag() {
        let root = unique_tmp_dir("bitemporal_codd");
        let src_db = root.join("src.db");
        let src_static = root.join("src_static");
        let bundle_dir = root.join("bundle");
        let dst_db = root.join("dst.db");
        let dst_static = root.join("dst_static");
        fs::create_dir_all(&src_static).expect("mkdir src_static");
        fs::create_dir_all(&dst_static).expect("mkdir dst_static");

        {
            let conn = open_connection(&src_db).expect("open src");
            init_schema(&conn).expect("init src");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br', NULL, 'country', 'Brasil', '76', '{}', '2026-01-01T00:00:00Z'),
                    ('br-pe-rec', 'br', 'municipality', 'Recife', '2611606', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z');",
            )
            .expect("seed territories");
            let db = capiba_store::sql_db::SqliteConnRef(&conn);
            capiba_store::territory_repo::upsert_territory_indicator_with_codd_db(
                &db,
                "br-pe-rec",
                "siconfi_rgf05_caixa_liquida_brl",
                -15_000_000,
                "brl",
                2025,
                "SICONFI RGF",
                Some("https://apidatalake.tesouro.gov.br/rgf"),
                true,
                Some("2025-Q2"),
                capiba_store::territory_repo::CODD_TAG_KNOWN,
                "2025-07-31T00:00:00Z",
            )
            .expect("known provisional");
            capiba_store::territory_repo::upsert_territory_indicator_with_codd_db(
                &db,
                "br-pe-rec",
                "anatel_sombra_digital_flag",
                0,
                "flag_0_1",
                2026,
                "ANATEL",
                None,
                false,
                Some("2026"),
                capiba_store::territory_repo::CODD_TAG_INAPPLICABLE,
                "2026-01-15T00:00:00Z",
            )
            .expect("imark");
        }
        {
            let dst_conn = open_connection(&dst_db).expect("open dst");
            init_schema(&dst_conn).expect("init dst");
        }

        let seed = "corpus-bundle-codd-test-seed";
        export_corpus_bundle(&src_db, &src_static, &bundle_dir, Some(seed)).expect("export");
        let kp = HybridKeypair::from_seed_material(seed).expect("kp");
        let report = apply_corpus_bundle(&dst_db, &dst_static, &bundle_dir, &[kp.public_key_info()])
            .expect("apply");
        assert!(report.tables_merged.iter().any(|t| t == "territory_indicators"));

        let dst_conn = open_connection(&dst_db).expect("reopen dst");
        let (prov, ref_p, tag_known): (i64, Option<String>, i64) = dst_conn
            .query_row(
                "SELECT is_provisional, reference_period, codd_tag
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-rec' AND metric_key = 'siconfi_rgf05_caixa_liquida_brl'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query merged known");
        assert_eq!(prov, 1);
        assert_eq!(ref_p.as_deref(), Some("2025-Q2"));
        assert_eq!(tag_known, i64::from(capiba_store::territory_repo::CODD_TAG_KNOWN));

        let tag_imark: i64 = dst_conn
            .query_row(
                "SELECT codd_tag FROM territory_indicators
                 WHERE territory_id = 'br-pe-rec' AND metric_key = 'anatel_sombra_digital_flag'",
                [],
                |r| r.get(0),
            )
            .expect("query merged imark");
        assert_eq!(tag_imark, i64::from(capiba_store::territory_repo::CODD_TAG_INAPPLICABLE));

        let _ = fs::remove_dir_all(&root);
    }
}
