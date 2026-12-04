//! Exportação e aplicação atômica de pacotes de corpus ETL (`corpus-bundle.zip` + `corpus-manifest.json`).
//!
//! - `--export-corpus-bundle <out_dir>`: compacta (`VACUUM INTO`), empacota `capiba_brasil.db` +
//!   `static/*.geojson` com deflate (`zip`) e gera `corpus-manifest.json` com SHA-256 e assinatura
//!   híbrida PQC (`ed25519+ml-dsa-65`) opcional.
//! - `--apply-corpus-bundle <in_dir>`: valida SHA-256 (e assinatura PQC se presente), extrai
//!   `static/*.geojson` atomicamente e faz merge das tabelas ETL no banco alvo preservando
//!   tabelas operacionais/federação e chaves de runtime em `authority_units.official_channels_json`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use capiba_core::sha256::{Sha256, hex_encode};
use capiba_store::db::{Connection, init_schema, open_connection};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{
    HybridKeypair, HybridPublicKeyInfo, HybridSignatureEnvelope, verify_with_public_key,
};
use serde::{Deserialize, Serialize};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use crate::common::hash::sha256_file;

pub const CORPUS_BUNDLE_FILENAME: &str = "corpus-bundle.zip";
pub const CORPUS_MANIFEST_FILENAME: &str = "corpus-manifest.json";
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

fn manifest_signing_message(manifest: &CorpusManifest) -> String {
    format!(
        "capiba:corpus-manifest:v1|{}|{}|{}",
        manifest.bundle_sha256, manifest.db_sha256, manifest.created_at
    )
}

fn collect_geojson_files(static_dir: &Path) -> StoreResult<Vec<(String, PathBuf)>> {
    if !static_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_geojson_recursive(static_dir, static_dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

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

/// Exporta `capiba_brasil.db` (após `VACUUM INTO`) + `static/**/*.geojson` para
/// `<out_dir>/corpus-bundle.zip` e grava `<out_dir>/corpus-manifest.json`.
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

    {
        let conn = open_connection(db_path)?;
        let escaped = temp_vacuum_db.display().to_string().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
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
            entry.name()
        )));
    }

    fs::rename(&part_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        StoreError::BadRequest(format!("Erro ao mover para {}: {e}", dest_path.display()))
    })?;
    Ok(())
}

fn bundle_table_exists(conn: &Connection, table_name: &str) -> StoreResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM bundle_db.sqlite_master WHERE type = 'table' AND name = ?1)",
        [table_name],
        |r| r.get(0),
    )?;
    Ok(exists != 0)
}

fn merge_bundle_tables(conn: &Connection, bundle_db_path: &Path) -> StoreResult<Vec<String>> {
    conn.execute("ATTACH DATABASE ?1 AS bundle_db", [bundle_db_path.to_string_lossy().as_ref()])?;

    let mut merged_tables = Vec::new();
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
                "INSERT OR IGNORE INTO main.authority_territories (
                    authority_unit_id, territory_id, coverage_role
                 )
                 SELECT authority_unit_id, territory_id, coverage_role
                 FROM bundle_db.authority_territories",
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
                    reference_year, source_name, source_url, updated_at
                 )
                 SELECT territory_id, metric_key, metric_value_x10000, unit,
                        reference_year, source_name, source_url, updated_at
                 FROM bundle_db.territory_indicators
                 WHERE 1=1
                 ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                    metric_value_x10000 = excluded.metric_value_x10000,
                    unit = excluded.unit,
                    source_url = COALESCE(excluded.source_url, main.territory_indicators.source_url),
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
                "INSERT OR IGNORE INTO main.community_orgs (
                    id, name, territory_id, org_type, verification_status,
                    public_key_pem, contact_public_json, created_at
                 )
                 SELECT id, name, territory_id, org_type, verification_status,
                        public_key_pem, contact_public_json, created_at
                 FROM bundle_db.community_orgs",
            ),
            (
                "contractors",
                "INSERT OR IGNORE INTO main.contractors (
                    id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 )
                 SELECT id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 FROM bundle_db.contractors",
            ),
            (
                "contractor_partners_qsa",
                "INSERT OR IGNORE INTO main.contractor_partners_qsa (
                    contractor_id, partner_name, partner_doc_hash,
                    role_description, reference_year, source_name
                 )
                 SELECT contractor_id, partner_name, partner_doc_hash,
                        role_description, reference_year, source_name
                 FROM bundle_db.contractor_partners_qsa",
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
                "INSERT OR IGNORE INTO main.contract_facilities (contract_id, facility_id)
                 SELECT contract_id, facility_id
                 FROM bundle_db.contract_facilities",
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
                tx.execute_batch(sql)?;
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

/// Verifica manifesto SHA-256 (e assinatura PQC se presente), extrai `static/**/*.geojson`
/// atomicamente e aplica merge das tabelas ETL em `db_path` preservando runtime e
/// `official_channels_json`.
pub fn apply_corpus_bundle(
    db_path: &Path,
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
    let mut archive = zip::ZipArchive::new(zf)
        .map_err(|e| StoreError::BadRequest(format!("ZIP de corpus inválido: {e}")))?;

    let pid = std::process::id();
    let temp_db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(temp_db_dir).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao criar {}: {e}", temp_db_dir.display()))
    })?;
    let temp_bundle_db = temp_db_dir.join(format!(".capiba_bundle_apply_{pid}.db"));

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

    let conn = open_connection(db_path)?;
    init_schema(&conn)?;
    let merge_res = merge_bundle_tables(&conn, &temp_bundle_db);
    let _ = fs::remove_file(&temp_bundle_db);
    let tables_merged = merge_res?;

    Ok(CorpusBundleApplyReport {
        in_dir: in_dir.display().to_string(),
        db_path: db_path.display().to_string(),
        static_dir: static_dir.display().to_string(),
        bundle_sha256: actual_bundle_sha,
        geojson_extracted: extracted_geojson,
        tables_merged,
        signature_verified,
    })
}

#[cfg(test)]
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
}
