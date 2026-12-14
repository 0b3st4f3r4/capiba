//! SQLite initialization (`bundled`, WAL mode) over `sql/schema.sql` and LOA catalog.

use std::path::Path;

#[cfg(feature = "sqlite")]
pub use rusqlite::{Connection, OpenFlags};
#[cfg(feature = "sqlite")]
use rusqlite::params;

use crate::error::{StoreError, StoreResult};

pub const SCHEMA_SQL: &str = include_str!("../../../sql/schema.sql");
pub const IDENTITY_SCHEMA_SQL: &str = include_str!("../../../sql/identity_schema.sql");

/// 10 Macro-domains aligned with official Brazilian budget functions (Portaria MOG nº 42/1999).
pub const DEFAULT_POLICY_DOMAINS: &[(&str, &str, &str, &str, i64, &str)] = &[
    (
        "infancia_juventude",
        "Infância, Juventude e Conselho Tutelar",
        "14",
        "243",
        1,
        "Direitos da criança e do adolescente, atendimento e estrutura dos Conselhos Tutelares.",
    ),
    (
        "educacao",
        "Creches, Escolas e Educação",
        "12",
        "365,361,362,364,366,367",
        1,
        "Educação infantil (creche/pré-escola), fundamental, médio, técnico, EJA e inclusiva.",
    ),
    (
        "saude",
        "Postos de Saúde, Hospitais e Saúde Mental",
        "10",
        "301,302,303,304,305",
        1,
        "Atenção básica (UBS/ESF), saúde mental (CAPS/CAPSi), urgência e assistência hospitalar.",
    ),
    (
        "assistencia_social",
        "CRAS, CREAS, Benefícios e Direitos Humanos",
        "08",
        "244,241,242,422",
        1,
        "Proteção social básica e especial (SUAS), segurança alimentar e direitos humanos.",
    ),
    (
        "cultura_esporte_lazer",
        "Cultura, Esporte e Lazer Comunitário",
        "13",
        "392,812,813",
        1,
        "Espaços culturais, bibliotecas, fomento cultural, quadras e lazer comunitário.",
    ),
    (
        "infraestrutura_saneamento_habitacao",
        "Água, Esgoto, Drenagem, Moradia e Ruas",
        "17",
        "512,451,482",
        0,
        "Abastecimento de água, esgotamento, drenagem urbana, iluminação e habitação popular.",
    ),
    (
        "mobilidade_transporte",
        "Ônibus, Metrô, Calçadas e Trânsito",
        "26",
        "453,782",
        0,
        "Transporte coletivo, acessibilidade em calçadas, ciclovias e segurança viária.",
    ),
    (
        "seguranca_ordem_publica",
        "Segurança Comunitária e Ordem Pública",
        "06",
        "181,182",
        0,
        "Policiamento ostensivo, guarda municipal, prevenção à violência e controle externo.",
    ),
    (
        "meio_ambiente_defesa_civil",
        "Meio Ambiente, Encostas, Árvores e Clima",
        "18",
        "541,542,182",
        0,
        "Proteção de encostas, áreas de risco, arborização, rios/manguezais e defesa civil.",
    ),
    (
        "orcamento_integridade_administracao",
        "Obras Paradas, Orçamento, Ouvidoria e Conduta",
        "04",
        "121,124,031,061,091",
        0,
        "Execução da LOA/PPA, licitações, obras paralisadas, transparência e conduta institucional.",
    ),
];

#[cfg(feature = "sqlite")]
fn clamp_u64_option(raw: Option<&str>, default: u64, min: u64, max: u64) -> u64 {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

#[cfg(feature = "sqlite")]
fn parse_clamped_env_u64(key: &str, default: u64, min: u64, max: u64) -> u64 {
    let val = std::env::var(key).ok();
    clamp_u64_option(val.as_deref(), default, min, max)
}

#[cfg(feature = "sqlite")]
pub fn open_connection(path: &Path) -> StoreResult<Connection> {
    let conn = if path.to_str() == Some(":memory:") {
        Connection::open_in_memory()?
    } else {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        Connection::open(path)?
    };
    let cache_kb = parse_clamped_env_u64("CAPIBA_SQLITE_CACHE_KB", 2048, 512, 65_536);
    let mmap_bytes = parse_clamped_env_u64("CAPIBA_SQLITE_MMAP_BYTES", 0, 0, 268_435_456);
    let wal_pages = parse_clamped_env_u64("CAPIBA_SQLITE_WAL_AUTOCHECKPOINT", 1000, 100, 10_000);
    let journal_limit = parse_clamped_env_u64(
        "CAPIBA_SQLITE_JOURNAL_LIMIT_BYTES",
        16_777_216,
        1_048_576,
        134_217_728,
    );

    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA temp_store = FILE; PRAGMA cache_size = -{cache_kb};"
    ))?;
    if path.to_str() != Some(":memory:") {
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA mmap_size = {mmap_bytes}; PRAGMA wal_autocheckpoint = {wal_pages}; PRAGMA journal_size_limit = {journal_limit};"
        ))?;
    }
    Ok(conn)
}

/// Opens a strictly read-only SQLite connection (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`)
/// with `query_only = ON`, `mmap_size = 0`, `busy_timeout = 5000`, and bounded `cache_size`.
#[cfg(feature = "sqlite")]
pub fn open_readonly_connection(path: &Path) -> StoreResult<Connection> {
    if path.to_str() == Some(":memory:") {
        return Err(StoreError::BadRequest(String::from(
            "open_readonly_connection não suporta banco ':memory:' efêmero.",
        )));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    let cache_kb = parse_clamped_env_u64("CAPIBA_SQLITE_CACHE_KB", 2048, 512, 65_536);
    conn.execute_batch(&format!(
        "PRAGMA query_only = ON; PRAGMA busy_timeout = 5000; PRAGMA cache_size = -{cache_kb}; PRAGMA mmap_size = 0;"
    ))?;
    Ok(conn)
}

/// Validates an ASCII SQL identifier (`[A-Za-z_][A-Za-z0-9_]*`, max 128 chars) before interpolation.
pub fn validate_sql_identifier(ident: &str) -> StoreResult<&str> {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(StoreError::BadRequest(format!(
            "Identificador SQL inválido (comprimento fora de 1..=128): '{ident}'"
        )));
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(StoreError::BadRequest(format!(
            "Identificador SQL inválido: '{ident}'"
        )));
    }
    Ok(ident)
}

/// Applies strict `0o600` owner-only permissions on Unix for sensitive SQLite databases and WAL/SHM sidecars.
pub fn harden_private_file_permissions(path: &Path) -> StoreResult<()> {
    #[cfg(unix)]
    if path.to_str() != Some(":memory:") && !path.as_os_str().is_empty() {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(0o600);
        if path.exists() {
            std::fs::set_permissions(path, mode.clone()).map_err(|e| {
                StoreError::Crypto(format!(
                    "Falha ao aplicar permissão 0o600 em '{}': {e}",
                    path.display()
                ))
            })?;
        }
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            if let Err(e) = std::fs::set_permissions(&sidecar, mode.clone())
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(StoreError::Crypto(format!(
                    "Falha ao aplicar permissão 0o600 em '{}': {e}",
                    sidecar.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(feature = "sqlite")]
pub fn open_identity_connection(path: &Path) -> StoreResult<Connection> {
    let conn = open_connection(path)?;
    harden_private_file_permissions(path)?;
    Ok(conn)
}

#[cfg(feature = "sqlite")]
pub fn init_identity_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(IDENTITY_SCHEMA_SQL)?;
    ensure_identity_idempotent_columns(conn)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    crate::migrations::record_sqlite_migration(
        conn,
        "0001_identity_baseline",
        "Identity vault baseline schema + schema_migrations",
        IDENTITY_SCHEMA_SQL,
    )?;
    crate::migrations::record_sqlite_migration(
        conn,
        crate::migrations::MIGRATION_0005_IDENTITY_VERSION,
        crate::migrations::MIGRATION_0005_IDENTITY_DESCRIPTION,
        IDENTITY_SCHEMA_SQL,
    )?;
    if let Some(p) = conn.path().filter(|s| !s.is_empty()) {
        harden_private_file_permissions(Path::new(p))?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn ensure_identity_idempotent_columns(conn: &Connection) -> StoreResult<()> {
    let cols = table_column_names(conn, "citizen_accounts")?;
    let additions: &[(&str, &str)] = &[
        ("email", "ALTER TABLE citizen_accounts ADD COLUMN email TEXT"),
        ("email_hash", "ALTER TABLE citizen_accounts ADD COLUMN email_hash TEXT"),
        ("email_masked", "ALTER TABLE citizen_accounts ADD COLUMN email_masked TEXT"),
        (
            "email_verified",
            "ALTER TABLE citizen_accounts ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1))",
        ),
        (
            "two_factor_email_enabled",
            "ALTER TABLE citizen_accounts ADD COLUMN two_factor_email_enabled INTEGER NOT NULL DEFAULT 0 CHECK (two_factor_email_enabled IN (0, 1))",
        ),
        ("govbr_sub", "ALTER TABLE citizen_accounts ADD COLUMN govbr_sub TEXT"),
        ("govbr_level", "ALTER TABLE citizen_accounts ADD COLUMN govbr_level TEXT"),
        ("govbr_linked_at", "ALTER TABLE citizen_accounts ADD COLUMN govbr_linked_at TEXT"),
        (
            "public_exposure_status",
            "ALTER TABLE citizen_accounts ADD COLUMN public_exposure_status TEXT NOT NULL DEFAULT 'none' CHECK (public_exposure_status IN ('none', 'public_servant', 'politician_or_pep', 'related_to_pep'))",
        ),
        (
            "public_exposure_role",
            "ALTER TABLE citizen_accounts ADD COLUMN public_exposure_role TEXT",
        ),
        (
            "public_exposure_org",
            "ALTER TABLE citizen_accounts ADD COLUMN public_exposure_org TEXT",
        ),
        (
            "public_exposure_relationship",
            "ALTER TABLE citizen_accounts ADD COLUMN public_exposure_relationship TEXT CHECK (public_exposure_relationship IS NULL OR public_exposure_relationship IN ('spouse_partner', 'first_degree_family', 'other_relative', 'close_associate', 'business_partner'))",
        ),
        (
            "lgpd_consent_version",
            "ALTER TABLE citizen_accounts ADD COLUMN lgpd_consent_version TEXT NOT NULL DEFAULT 'lgpd-v1-2026'",
        ),
        (
            "lgpd_consent_accepted_at",
            "ALTER TABLE citizen_accounts ADD COLUMN lgpd_consent_accepted_at TEXT",
        ),
        (
            "lgpd_consent_revoked_at",
            "ALTER TABLE citizen_accounts ADD COLUMN lgpd_consent_revoked_at TEXT",
        ),
        (
            "carcara_enabled",
            "ALTER TABLE citizen_accounts ADD COLUMN carcara_enabled INTEGER NOT NULL DEFAULT 0 CHECK (carcara_enabled IN (0, 1))",
        ),
        (
            "carcara_term_version",
            "ALTER TABLE citizen_accounts ADD COLUMN carcara_term_version TEXT",
        ),
        (
            "carcara_accepted_at",
            "ALTER TABLE citizen_accounts ADD COLUMN carcara_accepted_at TEXT",
        ),
        (
            "carcara_revoked_at",
            "ALTER TABLE citizen_accounts ADD COLUMN carcara_revoked_at TEXT",
        ),
    ];
    for &(col_name, ddl) in additions {
        if !cols.iter().any(|c| c == col_name) {
            conn.execute(ddl, [])?;
        }
    }

    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_citizen_accounts_email_hash
            ON citizen_accounts(email_hash) WHERE email_hash IS NOT NULL;
         CREATE UNIQUE INDEX IF NOT EXISTS idx_citizen_accounts_govbr_sub
            ON citizen_accounts(govbr_sub) WHERE govbr_sub IS NOT NULL;",
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn deduplicate_qsa_partners_if_needed(conn: &Connection) -> StoreResult<()> {
    let qsa_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'contractor_partners_qsa')",
        [],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if !qsa_exists {
        return Ok(());
    }
    let idx_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_qsa_contractor_partner_unique')",
        [],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if !idx_exists {
        conn.execute(
            "DELETE FROM contractor_partners_qsa
             WHERE id NOT IN (
                 SELECT MIN(id)
                 FROM contractor_partners_qsa
                 GROUP BY contractor_id, partner_doc_hash, reference_year
             )",
            [],
        )?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn ensure_pre_schema_nullifier_columns(conn: &Connection) -> StoreResult<()> {
    for tbl in [
        "signal_corroborations",
        "signal_community_attestations",
        "s3star_witness_attestations",
    ] {
        let safe_tbl = validate_sql_identifier(tbl)?;
        let cols = table_column_names(conn, safe_tbl)?;
        if !cols.is_empty() && !cols.iter().any(|c| c == "action_nullifier") {
            conn.execute(
                &format!("ALTER TABLE {safe_tbl} ADD COLUMN action_nullifier TEXT"),
                [],
            )?;
        }
    }
    let dd_cols = table_column_names(conn, "protected_signal_dead_drops")?;
    if !dd_cols.is_empty() {
        if !dd_cols.iter().any(|c| c == "bucket_seq") {
            conn.execute(
                "ALTER TABLE protected_signal_dead_drops ADD COLUMN bucket_seq INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !dd_cols.iter().any(|c| c == "box_quota_hmac") {
            conn.execute(
                "ALTER TABLE protected_signal_dead_drops ADD COLUMN box_quota_hmac TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
    }
    let ctr_cols = table_column_names(conn, "contractors")?;
    if !ctr_cols.is_empty() && !ctr_cols.iter().any(|c| c == "cnpj_root_8") {
        conn.execute("ALTER TABLE contractors ADD COLUMN cnpj_root_8 TEXT", [])?;
    }
    let sig_cols = table_column_names(conn, "algedonic_signals")?;
    if !sig_cols.is_empty() {
        if !sig_cols.iter().any(|c| c == "target_subject_kind") {
            conn.execute(
                "ALTER TABLE algedonic_signals ADD COLUMN target_subject_kind TEXT NOT NULL DEFAULT 'public_service' CHECK (target_subject_kind IN ('public_service', 'public_facility', 'public_contract', 'concession_operator'))",
                [],
            )?;
        }
        for col in [
            "contract_id",
            "contractor_id",
            "contractor_cnpj",
            "cnpj_root_8",
            "concession_id",
        ] {
            if !sig_cols.iter().any(|c| c == col) {
                conn.execute(
                    &format!("ALTER TABLE algedonic_signals ADD COLUMN {col} TEXT"),
                    [],
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
pub fn init_schema(conn: &Connection) -> StoreResult<()> {
    deduplicate_qsa_partners_if_needed(conn)?;
    migrate_table_rebuilds(conn)?;
    ensure_pre_schema_nullifier_columns(conn)?;
    conn.execute_batch(SCHEMA_SQL)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS temporal_vault_seals (
            id TEXT PRIMARY KEY,
            evidence_sha256 TEXT NOT NULL,
            territory_id TEXT REFERENCES territories(id) ON DELETE SET NULL,
            category TEXT NOT NULL,
            sealing_pubkey_hex TEXT NOT NULL,
            sealing_signature_hex TEXT NOT NULL,
            receipt_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL,
            ledger_seq INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_vault_seals_pubkey
            ON temporal_vault_seals(sealing_pubkey_hex);
        CREATE INDEX IF NOT EXISTS idx_vault_seals_evidence
            ON temporal_vault_seals(evidence_sha256);
        CREATE TRIGGER IF NOT EXISTS trg_temporal_vault_seals_no_update
        BEFORE UPDATE ON temporal_vault_seals
        BEGIN
            SELECT RAISE(ABORT, 'temporal_vault_seals is append-only (WORM): UPDATE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS trg_temporal_vault_seals_no_delete
        BEFORE DELETE ON temporal_vault_seals
        BEGIN
            SELECT RAISE(ABORT, 'temporal_vault_seals is append-only (WORM): DELETE is forbidden');
        END;
        PRAGMA foreign_keys = ON;",
    )?;
    ensure_idempotent_columns(conn)?;
    migrate_table_rebuilds(conn)?;
    seed_policy_domains(conn)?;
    crate::migrations::record_sqlite_migration(
        conn,
        "0001_civic_baseline",
        "Civic SQLite baseline schema + custody_ledger_kv + schema_migrations",
        SCHEMA_SQL,
    )?;
    crate::migrations::record_sqlite_migration(
        conn,
        "0002_phase1_micro_macro_and_safe_channel",
        "DAG regional meshes, rollup snapshots, RACI federative locks & safe-channel dead drops",
        SCHEMA_SQL,
    )?;
    crate::migrations::record_sqlite_migration(
        conn,
        "0003_patch_p0_hardening",
        "P0 hardening: territory cycle guard, RACI UPDATE triggers, embargo status, rollup data epoch & safe-channel v2",
        SCHEMA_SQL,
    )?;
    crate::migrations::record_sqlite_migration(
        conn,
        crate::migrations::MIGRATION_0004_VERSION,
        crate::migrations::MIGRATION_0004_DESCRIPTION,
        SCHEMA_SQL,
    )?;
    crate::migrations::record_sqlite_migration(
        conn,
        crate::migrations::MIGRATION_0005_VERSION,
        crate::migrations::MIGRATION_0005_DESCRIPTION,
        SCHEMA_SQL,
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn table_column_names(conn: &Connection, table: &str) -> StoreResult<Vec<String>> {
    let safe_table = validate_sql_identifier(table)?;
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({safe_table})"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols)
}

#[cfg(feature = "sqlite")]
fn migrate_table_rebuilds(conn: &Connection) -> StoreResult<()> {
    let terr_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'territories'",
            [],
            |r| r.get(0),
        )
        .ok();
    let needs_territories_rebuild = terr_sql
        .as_deref()
        .is_some_and(|s| !s.contains("immediate_region"));

    let prov_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'territory_data_provenance'",
            [],
            |r| r.get(0),
        )
        .ok();
    let needs_prov_rebuild = prov_sql
        .as_deref()
        .is_some_and(|s| !s.contains("measured_zero") || !s.contains("inapplicable"));

    let mut s3_stmt = conn.prepare("PRAGMA table_info(field_audits_s3star)")?;
    let s3_cols: Vec<(String, i64)> = s3_stmt
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(s3_stmt);

    let org_col_notnull = s3_cols
        .iter()
        .find(|(name, _)| name == "community_org_id")
        .is_some_and(|(_, notnull)| *notnull != 0);
    let has_actor_pk = s3_cols.iter().any(|(name, _)| name == "actor_pubkey_hex");
    let has_actor_sig = s3_cols.iter().any(|(name, _)| name == "actor_signature_hex");
    let has_quorum = s3_cols.iter().any(|(name, _)| name == "quorum_count");
    let needs_s3star_rebuild = !s3_cols.is_empty()
        && (org_col_notnull || !has_actor_pk || !has_actor_sig || !has_quorum);

    let sig_cols = table_column_names(conn, "algedonic_signals")?;
    let sig_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'algedonic_signals'",
            [],
            |r| r.get(0),
        )
        .ok();
    let needs_signals_rebuild = (sig_cols.iter().any(|c| c == "algedonic_score")
        && !sig_cols.iter().any(|c| c == "algedonic_score_x100"))
        || sig_sql
            .as_deref()
            .is_some_and(|s| !s.contains("carcara_collected"));
    let sig_has_ext_ch = sig_cols.iter().any(|c| c == "external_protocol_channel");
    let sig_has_ext_code = sig_cols.iter().any(|c| c == "external_protocol_code");
    let sig_has_loc_status = sig_cols.iter().any(|c| c == "location_verification_status");
    let sig_has_score_x100 = sig_cols.iter().any(|c| c == "algedonic_score_x100");
    let sig_has_pep = sig_cols.iter().any(|c| c == "reporter_pep_declared");
    let sig_has_carcara_col = sig_cols.iter().any(|c| c == "carcara_collected");
    let sig_has_carcara_consent = sig_cols.iter().any(|c| c == "carcara_verbal_consent");
    let sig_has_corr_nul = sig_cols.iter().any(|c| c == "author_corroborate_nullifier");
    let sig_has_att_nul = sig_cols.iter().any(|c| c == "author_attest_nullifier");
    let sig_has_embargo = sig_cols.iter().any(|c| c == "embargo_status");
    let sig_has_embargo_until = sig_cols.iter().any(|c| c == "protective_embargo_until");
    let sig_has_subj_kind = sig_cols.iter().any(|c| c == "target_subject_kind");
    let sig_has_contract_id = sig_cols.iter().any(|c| c == "contract_id");
    let sig_has_contractor_id = sig_cols.iter().any(|c| c == "contractor_id");
    let sig_has_contractor_cnpj = sig_cols.iter().any(|c| c == "contractor_cnpj");
    let sig_has_cnpj_root_8 = sig_cols.iter().any(|c| c == "cnpj_root_8");
    let sig_has_concession_id = sig_cols.iter().any(|c| c == "concession_id");

    let ind_cols = table_column_names(conn, "territory_indicators")?;
    let needs_indicators_rebuild = ind_cols.iter().any(|c| c == "metric_value")
        && !ind_cols.iter().any(|c| c == "metric_value_x10000");

    let vote_cols = table_column_names(conn, "mandate_territory_votes")?;
    let needs_votes_rebuild = vote_cols.iter().any(|c| c == "vote_share")
        && !vote_cols.iter().any(|c| c == "vote_share_ppm");

    let au_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'authority_units'",
            [],
            |r| r.get(0),
        )
        .ok();
    let needs_authority_units_rebuild = au_sql
        .as_deref()
        .is_some_and(|s| !s.contains("regulatory_agency") || !s.contains("regional_sectoral"));

    let crr_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'competence_routing_rules'",
            [],
            |r| r.get(0),
        )
        .ok();
    let needs_routing_rules_rebuild = crr_sql
        .as_deref()
        .is_some_and(|s| !s.contains("regional_sectoral"));

    if !needs_territories_rebuild
        && !needs_prov_rebuild
        && !needs_s3star_rebuild
        && !needs_signals_rebuild
        && !needs_indicators_rebuild
        && !needs_votes_rebuild
        && !needs_authority_units_rebuild
        && !needs_routing_rules_rebuild
    {
        return Ok(());
    }

    let prev_fk: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap_or(1);
    if conn.is_autocommit() {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    }

    let res = (|| -> StoreResult<()> {
        let tx = conn.unchecked_transaction()?;

        if needs_territories_rebuild {
            tx.execute_batch(
                "CREATE TABLE territories_new (
                    id TEXT PRIMARY KEY,
                    parent_id TEXT REFERENCES territories_new(id) ON DELETE RESTRICT,
                    level TEXT NOT NULL CHECK (
                        level IN (
                            'country',
                            'macroregion',
                            'state',
                            'intermediate_region',
                            'immediate_region',
                            'metropolitan_region',
                            'health_region',
                            'intermunicipal_consortium',
                            'watershed_basin',
                            'biome',
                            'municipality',
                            'judicial_district',
                            'rpa_or_district',
                            'neighborhood',
                            'census_tract',
                            'electoral_zone',
                            'custom_zone'
                        )
                    ),
                    name TEXT NOT NULL,
                    ibge_code TEXT,
                    geometry_ref TEXT,
                    centroid_lat REAL,
                    centroid_lon REAL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                INSERT INTO territories_new (
                    id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json, created_at
                )
                SELECT
                    id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json, created_at
                FROM territories;
                DROP TABLE territories;
                ALTER TABLE territories_new RENAME TO territories;
                CREATE INDEX IF NOT EXISTS idx_territories_parent ON territories(parent_id);
                CREATE INDEX IF NOT EXISTS idx_territories_level ON territories(level);
                CREATE INDEX IF NOT EXISTS idx_territories_ibge ON territories(ibge_code);
                CREATE INDEX IF NOT EXISTS idx_territories_level_coords ON territories(level, centroid_lat, centroid_lon);
                CREATE INDEX IF NOT EXISTS idx_territories_parent_level ON territories(parent_id, level);",
            )?;
        }

        if needs_prov_rebuild {
            tx.execute_batch(
                "CREATE TABLE territory_data_provenance_new (
                    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                    axis_code TEXT NOT NULL CHECK (axis_code IN ('A', 'B', 'C', 'D', 'E', 'F')),
                    source_code TEXT NOT NULL,
                    source_label TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'ingested',
                            'measured_zero',
                            'inapplicable',
                            'entity_omission_verified',
                            'connector_pending',
                            'source_unavailable'
                        )
                    ),
                    reference_year INTEGER,
                    records_count INTEGER NOT NULL DEFAULT 0 CHECK (records_count >= 0),
                    source_url TEXT,
                    payload_sha256 TEXT,
                    detail TEXT NOT NULL DEFAULT '',
                    checked_at TEXT NOT NULL,
                    PRIMARY KEY (territory_id, source_code)
                );
                INSERT INTO territory_data_provenance_new (
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, source_url, payload_sha256, detail, checked_at
                )
                SELECT
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, source_url, payload_sha256, detail, checked_at
                FROM territory_data_provenance;
                DROP TABLE territory_data_provenance;
                ALTER TABLE territory_data_provenance_new RENAME TO territory_data_provenance;
                CREATE INDEX IF NOT EXISTS idx_provenance_territory_axis
                    ON territory_data_provenance(territory_id, axis_code, status);",
            )?;
        }

        if needs_s3star_rebuild {
            let pk_expr = if has_actor_pk { "actor_pubkey_hex" } else { "NULL" };
            let sig_expr = if has_actor_sig { "actor_signature_hex" } else { "NULL" };
            let quorum_expr = if has_quorum { "COALESCE(quorum_count, 1)" } else { "1" };
            let rebuild_sql = format!(
                "CREATE TABLE field_audits_s3star_new (
                    id TEXT PRIMARY KEY,
                    contract_id TEXT REFERENCES public_contracts(id) ON DELETE SET NULL,
                    facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
                    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
                    community_org_id TEXT REFERENCES community_orgs(id) ON DELETE RESTRICT,
                    actor_pubkey_hex TEXT,
                    actor_signature_hex TEXT,
                    quorum_count INTEGER NOT NULL DEFAULT 1,
                    finding_status TEXT NOT NULL CHECK (
                        finding_status IN ('regular_verified', 'irregularity_found', 'access_denied')
                    ),
                    summary TEXT NOT NULL,
                    evidence_hash TEXT,
                    created_at TEXT NOT NULL
                );
                INSERT INTO field_audits_s3star_new (
                    id, contract_id, facility_id, territory_id, community_org_id,
                    actor_pubkey_hex, actor_signature_hex, quorum_count,
                    finding_status, summary, evidence_hash, created_at
                )
                SELECT
                    id, contract_id, facility_id, territory_id, community_org_id,
                    {pk_expr}, {sig_expr}, {quorum_expr},
                    finding_status, summary, evidence_hash, created_at
                FROM field_audits_s3star;
                DROP TABLE field_audits_s3star;
                ALTER TABLE field_audits_s3star_new RENAME TO field_audits_s3star;
                CREATE INDEX IF NOT EXISTS idx_s3star_contract ON field_audits_s3star(contract_id);
                CREATE INDEX IF NOT EXISTS idx_s3star_facility ON field_audits_s3star(facility_id);
                CREATE INDEX IF NOT EXISTS idx_s3star_territory ON field_audits_s3star(territory_id);"
            );
            tx.execute_batch(&rebuild_sql)?;
        }

        if needs_signals_rebuild {
            let ext_ch_expr = if sig_has_ext_ch {
                "external_protocol_channel"
            } else {
                "NULL"
            };
            let ext_code_expr = if sig_has_ext_code {
                "external_protocol_code"
            } else {
                "NULL"
            };
            let loc_expr = if sig_has_loc_status {
                "COALESCE(location_verification_status, 'not_provided')"
            } else {
                "'not_provided'"
            };
            let score_expr = if sig_has_score_x100 {
                "COALESCE(algedonic_score_x100, 0)"
            } else {
                "COALESCE(CAST(ROUND(algedonic_score * 100.0) AS INTEGER), 0)"
            };
            let pep_expr = if sig_has_pep {
                "COALESCE(reporter_pep_declared, 0)"
            } else {
                "0"
            };
            let carcara_col_expr = if sig_has_carcara_col {
                "COALESCE(carcara_collected, 0)"
            } else {
                "0"
            };
            let carcara_consent_expr = if sig_has_carcara_consent {
                "COALESCE(carcara_verbal_consent, 0)"
            } else {
                "0"
            };
            let corr_nul_expr = if sig_has_corr_nul {
                "author_corroborate_nullifier"
            } else {
                "NULL"
            };
            let att_nul_expr = if sig_has_att_nul {
                "author_attest_nullifier"
            } else {
                "NULL"
            };
            let embargo_expr = if sig_has_embargo {
                "COALESCE(embargo_status, 'none')"
            } else {
                "'none'"
            };
            let embargo_until_expr = if sig_has_embargo_until {
                "protective_embargo_until"
            } else {
                "NULL"
            };
            let subj_kind_expr = if sig_has_subj_kind {
                "COALESCE(target_subject_kind, 'public_service')"
            } else {
                "'public_service'"
            };
            let contract_expr = if sig_has_contract_id { "contract_id" } else { "NULL" };
            let contractor_expr = if sig_has_contractor_id { "contractor_id" } else { "NULL" };
            let cnpj_expr = if sig_has_contractor_cnpj { "contractor_cnpj" } else { "NULL" };
            let root8_expr = if sig_has_cnpj_root_8 { "cnpj_root_8" } else { "NULL" };
            let concession_expr = if sig_has_concession_id { "concession_id" } else { "NULL" };
            let rebuild_sql = format!(
                "CREATE TABLE algedonic_signals_new (
                    id TEXT PRIMARY KEY,
                    protocol_code TEXT NOT NULL UNIQUE,
                    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
                    facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
                    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
                    demand_nature TEXT NOT NULL CHECK (
                        demand_nature IN (
                            'service_or_infrastructure_gap',
                            'rights_omission_or_denial',
                            'normative_or_budget_need',
                            'institutional_misconduct',
                            'judicial_order_noncompliance',
                            'community_partnership'
                        )
                    ),
                    federative_sphere TEXT NOT NULL CHECK (
                        federative_sphere IN ('sub_municipal', 'municipal', 'state', 'federal')
                    ),
                    primary_authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
                    current_escalation_stage INTEGER NOT NULL DEFAULT 1 CHECK (current_escalation_stage BETWEEN 1 AND 4),
                    severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
                    summary TEXT NOT NULL,
                    external_protocol_channel TEXT,
                    external_protocol_code TEXT,
                    location_verification_status TEXT NOT NULL DEFAULT 'not_provided' CHECK (
                        location_verification_status IN ('not_provided', 'gps_matched', 'gps_outside_target')
                    ),
                    reporter_pseudonym_hash TEXT NOT NULL,
                    reporter_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (reporter_pep_declared IN (0, 1)),
                    carcara_collected INTEGER NOT NULL DEFAULT 0 CHECK (carcara_collected IN (0, 1)),
                    carcara_verbal_consent INTEGER NOT NULL DEFAULT 0 CHECK (carcara_verbal_consent IN (0, 1)),
                    author_corroborate_nullifier TEXT,
                    author_attest_nullifier TEXT,
                    trust_tier TEXT NOT NULL DEFAULT 'logged' CHECK (
                        trust_tier IN (
                            'logged',
                            'carcara_collected',
                            'flagged_anomaly',
                            'mediated_institutional',
                            'corroborated',
                            'alert_ready',
                            'dispatched',
                            'response_under_review',
                            'resolved_confirmed',
                            'reopened',
                            'retracted',
                            'escalated'
                        )
                    ),
                    algedonic_score_x100 INTEGER NOT NULL DEFAULT 0,
                    embargo_status TEXT NOT NULL DEFAULT 'none' CHECK (
                        embargo_status IN (
                            'none',
                            'embargoed_pending_guarantor',
                            'guarantor_cleared',
                            'auto_escalated_168h'
                        )
                    ),
                    protective_embargo_until TEXT,
                    target_subject_kind TEXT NOT NULL DEFAULT 'public_service' CHECK (
                        target_subject_kind IN (
                            'public_service',
                            'public_facility',
                            'public_contract',
                            'concession_operator'
                        )
                    ),
                    contract_id TEXT,
                    contractor_id TEXT,
                    contractor_cnpj TEXT,
                    cnpj_root_8 TEXT,
                    concession_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    sla_due_at TEXT
                );
                INSERT INTO algedonic_signals_new (
                    id, protocol_code, territory_id, facility_id,
                    policy_domain_code, demand_nature, federative_sphere,
                    primary_authority_unit_id, current_escalation_stage,
                    severity, summary, external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    author_corroborate_nullifier, author_attest_nullifier, trust_tier,
                    algedonic_score_x100, embargo_status, protective_embargo_until,
                    target_subject_kind, contract_id, contractor_id, contractor_cnpj,
                    cnpj_root_8, concession_id, created_at, updated_at, sla_due_at
                )
                SELECT
                    id, protocol_code, territory_id, facility_id,
                    policy_domain_code, demand_nature, federative_sphere,
                    primary_authority_unit_id, current_escalation_stage,
                    severity, summary, {ext_ch_expr}, {ext_code_expr},
                    {loc_expr}, reporter_pseudonym_hash, {pep_expr},
                    {carcara_col_expr}, {carcara_consent_expr},
                    {corr_nul_expr}, {att_nul_expr}, trust_tier,
                    {score_expr}, {embargo_expr}, {embargo_until_expr},
                    {subj_kind_expr}, {contract_expr}, {contractor_expr}, {cnpj_expr},
                    {root8_expr}, {concession_expr}, created_at, updated_at, sla_due_at
                FROM algedonic_signals;
                DROP TABLE algedonic_signals;
                ALTER TABLE algedonic_signals_new RENAME TO algedonic_signals;
                CREATE INDEX IF NOT EXISTS idx_signals_territory_domain
                    ON algedonic_signals(territory_id, policy_domain_code, created_at);
                CREATE INDEX IF NOT EXISTS idx_signals_primary_tier
                    ON algedonic_signals(primary_authority_unit_id, trust_tier);
                CREATE INDEX IF NOT EXISTS idx_signals_score
                    ON algedonic_signals(algedonic_score_x100 DESC);
                CREATE INDEX IF NOT EXISTS idx_signals_subject_kind
                    ON algedonic_signals(target_subject_kind, trust_tier);
                CREATE INDEX IF NOT EXISTS idx_signals_contract
                    ON algedonic_signals(contract_id);
                CREATE INDEX IF NOT EXISTS idx_signals_concession
                    ON algedonic_signals(concession_id);
                CREATE INDEX IF NOT EXISTS idx_signals_facility
                    ON algedonic_signals(facility_id);
                CREATE INDEX IF NOT EXISTS idx_signals_tier_sla
                    ON algedonic_signals(trust_tier, sla_due_at);"
            );
            tx.execute_batch(&rebuild_sql)?;
        }

        if needs_indicators_rebuild {
            tx.execute_batch(
                "CREATE TABLE territory_indicators_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                    metric_key TEXT NOT NULL,
                    metric_value_x10000 INTEGER NOT NULL DEFAULT 0,
                    unit TEXT NOT NULL DEFAULT 'count',
                    reference_year INTEGER NOT NULL,
                    source_name TEXT NOT NULL,
                    source_url TEXT,
                    updated_at TEXT NOT NULL,
                    UNIQUE (territory_id, metric_key, reference_year, source_name)
                );
                INSERT INTO territory_indicators_new (
                    id, territory_id, metric_key, metric_value_x10000, unit,
                    reference_year, source_name, source_url, updated_at
                )
                SELECT
                    id, territory_id, metric_key,
                    COALESCE(CAST(ROUND(metric_value * 10000.0) AS INTEGER), 0),
                    unit, reference_year, source_name, source_url, updated_at
                FROM territory_indicators;
                DROP TABLE territory_indicators;
                ALTER TABLE territory_indicators_new RENAME TO territory_indicators;
                CREATE INDEX IF NOT EXISTS idx_indicators_territory ON territory_indicators(territory_id);
                CREATE INDEX IF NOT EXISTS idx_indicators_metric ON territory_indicators(metric_key, reference_year);",
            )?;
        }

        if needs_votes_rebuild {
            tx.execute_batch(
                "CREATE TABLE mandate_territory_votes_new (
                    mandate_id TEXT NOT NULL REFERENCES mandates(id) ON DELETE CASCADE,
                    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
                    election_year INTEGER NOT NULL,
                    nominal_votes INTEGER NOT NULL CHECK (nominal_votes >= 0),
                    vote_share_ppm INTEGER NOT NULL DEFAULT 0,
                    source_name TEXT NOT NULL DEFAULT 'TSE Dados Abertos',
                    PRIMARY KEY (mandate_id, territory_id, election_year)
                );
                INSERT INTO mandate_territory_votes_new (
                    mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
                )
                SELECT
                    mandate_id, territory_id, election_year, nominal_votes,
                    COALESCE(CAST(ROUND(vote_share * 1000000.0) AS INTEGER), 0),
                    source_name
                FROM mandate_territory_votes;
                DROP TABLE mandate_territory_votes;
                ALTER TABLE mandate_territory_votes_new RENAME TO mandate_territory_votes;
                CREATE INDEX IF NOT EXISTS idx_mandate_votes_lookup
                    ON mandate_territory_votes(territory_id, election_year, nominal_votes DESC);",
            )?;
        }

        if needs_authority_units_rebuild {
            let au_cols = table_column_names(&tx, "authority_units")?;
            let domain_expr = if au_cols.iter().any(|c| c == "policy_domain_code") {
                "policy_domain_code"
            } else {
                "NULL"
            };
            let tax_expr = if au_cols.iter().any(|c| c == "institution_taxonomy_code") {
                "institution_taxonomy_code"
            } else {
                "NULL"
            };
            let rebuild_au_sql = format!(
                "CREATE TABLE authority_units_new (
                    id TEXT PRIMARY KEY,
                    parent_unit_id TEXT REFERENCES authority_units_new(id) ON DELETE RESTRICT,
                    name TEXT NOT NULL,
                    branch TEXT NOT NULL CHECK (
                        branch IN (
                            'executive',
                            'legislative',
                            'judiciary',
                            'public_prosecutor',
                            'public_defender',
                            'audit_and_control',
                            'participatory_council'
                        )
                    ),
                    unit_kind TEXT NOT NULL CHECK (
                        unit_kind IN (
                            'executive_head',
                            'secretariat_or_ministry',
                            'autarchy_or_agency',
                            'regional_office',
                            'legislative_house',
                            'legislative_committee',
                            'parliamentary_office',
                            'judicial_court_or_vara',
                            'judicial_corregedoria_or_cnj',
                            'prosecutor_office',
                            'defender_nucleus',
                            'comptroller_or_ombudsman',
                            'audit_court',
                            'tutelary_council',
                            'rights_or_policy_council',
                            'regulatory_agency',
                            'public_consortium',
                            'state_owned_enterprise',
                            'regional_sector_office',
                            'development_or_foment_entity',
                            'public_advocacy',
                            'security_or_penal_force',
                            'antitrust_or_consumer_body'
                        )
                    ),
                    scope_level TEXT NOT NULL CHECK (
                        scope_level IN (
                            'sub_municipal',
                            'municipal',
                            'state',
                            'federal',
                            'regional_sectoral',
                            'intermunicipal',
                            'metropolitan_ride',
                            'macro_regional'
                        )
                    ),
                    can_receive_direct_dispatch INTEGER NOT NULL DEFAULT 1 CHECK (
                        can_receive_direct_dispatch IN (0, 1)
                    ),
                    escalation_target_id TEXT REFERENCES authority_units_new(id) ON DELETE SET NULL,
                    sla_days INTEGER NOT NULL DEFAULT 15 CHECK (sla_days > 0),
                    policy_domain_code TEXT,
                    institution_taxonomy_code TEXT,
                    official_channels_json TEXT NOT NULL DEFAULT '{{}}',
                    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
                    created_at TEXT NOT NULL
                );
                INSERT INTO authority_units_new (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, escalation_target_id, sla_days,
                    policy_domain_code, institution_taxonomy_code, official_channels_json,
                    active, created_at
                )
                SELECT
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, escalation_target_id, sla_days,
                    {domain_expr}, {tax_expr}, official_channels_json,
                    active, created_at
                FROM authority_units;
                DROP TABLE authority_units;
                ALTER TABLE authority_units_new RENAME TO authority_units;
                CREATE INDEX IF NOT EXISTS idx_authority_units_parent ON authority_units(parent_unit_id);
                CREATE INDEX IF NOT EXISTS idx_authority_units_branch ON authority_units(branch, unit_kind);
                CREATE INDEX IF NOT EXISTS idx_authority_units_scope ON authority_units(scope_level);"
            );
            tx.execute_batch(&rebuild_au_sql)?;
        }

        if needs_routing_rules_rebuild {
            tx.execute_batch(
                "CREATE TABLE competence_routing_rules_new (
                    id TEXT PRIMARY KEY,
                    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE CASCADE,
                    demand_nature TEXT NOT NULL CHECK (
                        demand_nature IN (
                            'service_or_infrastructure_gap',
                            'rights_omission_or_denial',
                            'normative_or_budget_need',
                            'institutional_misconduct',
                            'judicial_order_noncompliance',
                            'community_partnership'
                        )
                    ),
                    federative_sphere TEXT NOT NULL CHECK (
                        federative_sphere IN ('sub_municipal', 'municipal', 'state', 'federal')
                    ),
                    target_unit_kind TEXT NOT NULL,
                    target_scope_level TEXT NOT NULL CHECK (
                        target_scope_level IN (
                            'sub_municipal',
                            'municipal',
                            'state',
                            'federal',
                            'regional_sectoral',
                            'intermunicipal',
                            'metropolitan_ride',
                            'macro_regional'
                        )
                    ),
                    authority_unit_id TEXT REFERENCES authority_units(id) ON DELETE CASCADE,
                    raci_role TEXT NOT NULL CHECK (
                        raci_role IN (
                            'primary_executor',
                            'articulator_requester',
                            'legislative_oversight',
                            'legal_guarantor',
                            'audit_control',
                            'judicial_forum_ref'
                        )
                    ),
                    activation_stage INTEGER NOT NULL CHECK (activation_stage BETWEEN 1 AND 4),
                    include_top_k_legislators INTEGER NOT NULL DEFAULT 0 CHECK (include_top_k_legislators >= 0),
                    notes TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO competence_routing_rules_new (
                    id, policy_domain_code, demand_nature, federative_sphere,
                    target_unit_kind, target_scope_level, authority_unit_id,
                    raci_role, activation_stage, include_top_k_legislators, notes
                )
                SELECT
                    id, policy_domain_code, demand_nature, federative_sphere,
                    target_unit_kind, target_scope_level, authority_unit_id,
                    raci_role, activation_stage, include_top_k_legislators, notes
                FROM competence_routing_rules;
                DROP TABLE competence_routing_rules;
                ALTER TABLE competence_routing_rules_new RENAME TO competence_routing_rules;
                CREATE INDEX IF NOT EXISTS idx_routing_rules_matrix
                    ON competence_routing_rules(policy_domain_code, demand_nature, federative_sphere, activation_stage);",
            )?;
        }

        tx.commit()?;
        Ok(())
    })();

    if conn.is_autocommit() && prev_fk != 0 {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    }
    res?;

    if conn.is_autocommit() {
        let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let fk_violations: Vec<(String, i64, String, i64)> = fk_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        if !fk_violations.is_empty() {
            return Err(crate::error::StoreError::Conflict(format!(
                "Violação de integridade referencial após migração: {:?}",
                fk_violations
            )));
        }
    }

    Ok(())
}

#[cfg(feature = "sqlite")]
fn ensure_idempotent_columns(conn: &Connection) -> StoreResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(algedonic_signals)")?;
    let sig_cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !sig_cols.iter().any(|c| c == "external_protocol_channel") {
        conn.execute("ALTER TABLE algedonic_signals ADD COLUMN external_protocol_channel TEXT", [])?;
    }
    if !sig_cols.iter().any(|c| c == "external_protocol_code") {
        conn.execute("ALTER TABLE algedonic_signals ADD COLUMN external_protocol_code TEXT", [])?;
    }
    if !sig_cols.iter().any(|c| c == "location_verification_status") {
        conn.execute(
            "ALTER TABLE algedonic_signals ADD COLUMN location_verification_status TEXT NOT NULL DEFAULT 'not_provided'",
            [],
        )?;
    }
    if !sig_cols.iter().any(|c| c == "author_corroborate_nullifier") {
        conn.execute(
            "ALTER TABLE algedonic_signals ADD COLUMN author_corroborate_nullifier TEXT",
            [],
        )?;
    }
    if !sig_cols.iter().any(|c| c == "author_attest_nullifier") {
        conn.execute(
            "ALTER TABLE algedonic_signals ADD COLUMN author_attest_nullifier TEXT",
            [],
        )?;
    }

    let mut cp_stmt = conn.prepare("PRAGMA table_info(ledger_checkpoints)")?;
    let cp_cols: Vec<String> = cp_stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !cp_cols.iter().any(|c| c == "signature_scheme") {
        conn.execute("ALTER TABLE ledger_checkpoints ADD COLUMN signature_scheme TEXT", [])?;
    }
    if !cp_cols.iter().any(|c| c == "signature_hex") {
        conn.execute("ALTER TABLE ledger_checkpoints ADD COLUMN signature_hex TEXT", [])?;
    }
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_checkpoints_seq_start ON ledger_checkpoints(seq_start)",
        [],
    )?;

    let mut au_stmt = conn.prepare("PRAGMA table_info(authority_units)")?;
    let au_cols: Vec<String> = au_stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !au_cols.iter().any(|c| c == "policy_domain_code") {
        conn.execute("ALTER TABLE authority_units ADD COLUMN policy_domain_code TEXT", [])?;
    }

    let mut m_stmt = conn.prepare("PRAGMA table_info(mandates)")?;
    let m_cols: Vec<String> = m_stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !m_cols.iter().any(|c| c == "election_year") {
        conn.execute("ALTER TABLE mandates ADD COLUMN election_year INTEGER", [])?;
    }
    if !m_cols.iter().any(|c| c == "term_status") {
        conn.execute(
            "ALTER TABLE mandates ADD COLUMN term_status TEXT NOT NULL DEFAULT 'in_office'",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_mandates_cycle ON mandates(election_year, term_status)",
        [],
    )?;

    let mut ctr_stmt = conn.prepare("PRAGMA table_info(contractors)")?;
    let ctr_cols: Vec<String> = ctr_stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !ctr_cols.iter().any(|c| c == "metadata_json") {
        conn.execute(
            "ALTER TABLE contractors ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'",
            [],
        )?;
    }

    let ensure_col = |table: &str, col: &str, alter_sql: &str| -> StoreResult<()> {
        let mut s = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = s
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !cols.iter().any(|c| c == col) {
            conn.execute(alter_sql, [])?;
        }
        Ok(())
    };
    ensure_col(
        "territory_data_provenance",
        "source_total_records",
        "ALTER TABLE territory_data_provenance ADD COLUMN source_total_records INTEGER",
    )?;
    ensure_col(
        "territory_data_provenance",
        "is_truncated",
        "ALTER TABLE territory_data_provenance ADD COLUMN is_truncated INTEGER NOT NULL DEFAULT 0 CHECK (is_truncated IN (0, 1))",
    )?;
    ensure_col(
        "territory_data_provenance",
        "reference_period",
        "ALTER TABLE territory_data_provenance ADD COLUMN reference_period TEXT",
    )?;
    ensure_col(
        "territory_data_provenance",
        "is_provisional",
        "ALTER TABLE territory_data_provenance ADD COLUMN is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1))",
    )?;
    ensure_col(
        "territory_data_provenance",
        "budget_basis",
        "ALTER TABLE territory_data_provenance ADD COLUMN budget_basis TEXT",
    )?;
    ensure_col(
        "territory_indicators",
        "is_provisional",
        "ALTER TABLE territory_indicators ADD COLUMN is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1))",
    )?;
    ensure_col(
        "territory_indicators",
        "reference_period",
        "ALTER TABLE territory_indicators ADD COLUMN reference_period TEXT",
    )?;
    ensure_col(
        "budget_execution_loa",
        "reference_period",
        "ALTER TABLE budget_execution_loa ADD COLUMN reference_period TEXT",
    )?;
    ensure_col(
        "budget_execution_loa",
        "is_provisional",
        "ALTER TABLE budget_execution_loa ADD COLUMN is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1))",
    )?;
    ensure_col(
        "budget_execution_loa",
        "budget_basis",
        "ALTER TABLE budget_execution_loa ADD COLUMN budget_basis TEXT NOT NULL DEFAULT 'dca_committed'",
    )?;
    ensure_col(
        "contractor_partners_qsa",
        "cpf_cnpj_socio",
        "ALTER TABLE contractor_partners_qsa ADD COLUMN cpf_cnpj_socio TEXT",
    )?;
    ensure_col(
        "public_contracts",
        "metadata_json",
        "ALTER TABLE public_contracts ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'",
    )?;
    ensure_col(
        "signal_corroborations",
        "action_nullifier",
        "ALTER TABLE signal_corroborations ADD COLUMN action_nullifier TEXT",
    )?;
    ensure_col(
        "signal_community_attestations",
        "action_nullifier",
        "ALTER TABLE signal_community_attestations ADD COLUMN action_nullifier TEXT",
    )?;
    ensure_col(
        "s3star_witness_attestations",
        "action_nullifier",
        "ALTER TABLE s3star_witness_attestations ADD COLUMN action_nullifier TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "reporter_pep_declared",
        "ALTER TABLE algedonic_signals ADD COLUMN reporter_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (reporter_pep_declared IN (0, 1))",
    )?;
    ensure_col(
        "algedonic_signals",
        "carcara_collected",
        "ALTER TABLE algedonic_signals ADD COLUMN carcara_collected INTEGER NOT NULL DEFAULT 0 CHECK (carcara_collected IN (0, 1))",
    )?;
    ensure_col(
        "algedonic_signals",
        "carcara_verbal_consent",
        "ALTER TABLE algedonic_signals ADD COLUMN carcara_verbal_consent INTEGER NOT NULL DEFAULT 0 CHECK (carcara_verbal_consent IN (0, 1))",
    )?;
    ensure_col(
        "signal_corroborations",
        "actor_pep_declared",
        "ALTER TABLE signal_corroborations ADD COLUMN actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1))",
    )?;
    ensure_col(
        "signal_community_attestations",
        "actor_pep_declared",
        "ALTER TABLE signal_community_attestations ADD COLUMN actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1))",
    )?;
    ensure_col(
        "s3star_witness_attestations",
        "actor_pep_declared",
        "ALTER TABLE s3star_witness_attestations ADD COLUMN actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1))",
    )?;
    ensure_col(
        "field_audits_s3star",
        "pep_witness_count",
        "ALTER TABLE field_audits_s3star ADD COLUMN pep_witness_count INTEGER NOT NULL DEFAULT 0 CHECK (pep_witness_count >= 0)",
    )?;
    ensure_col(
        "authority_events",
        "response_kind",
        "ALTER TABLE authority_events ADD COLUMN response_kind TEXT NOT NULL DEFAULT 'substantive_response' CHECK (response_kind IN ('protocol_only', 'substantive_response'))",
    )?;
    ensure_col(
        "algedonic_signals",
        "embargo_status",
        "ALTER TABLE algedonic_signals ADD COLUMN embargo_status TEXT NOT NULL DEFAULT 'none' CHECK (embargo_status IN ('none', 'embargoed_pending_guarantor', 'guarantor_cleared', 'auto_escalated_168h'))",
    )?;
    ensure_col(
        "algedonic_signals",
        "protective_embargo_until",
        "ALTER TABLE algedonic_signals ADD COLUMN protective_embargo_until TEXT",
    )?;
    ensure_col(
        "territory_rollup_snapshots",
        "data_epoch_sha256",
        "ALTER TABLE territory_rollup_snapshots ADD COLUMN data_epoch_sha256 TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_col(
        "protected_signal_dead_drops",
        "bucket_seq",
        "ALTER TABLE protected_signal_dead_drops ADD COLUMN bucket_seq INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_col(
        "protected_signal_dead_drops",
        "box_quota_hmac",
        "ALTER TABLE protected_signal_dead_drops ADD COLUMN box_quota_hmac TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_col(
        "authority_units",
        "institution_taxonomy_code",
        "ALTER TABLE authority_units ADD COLUMN institution_taxonomy_code TEXT",
    )?;
    ensure_col(
        "contractors",
        "cnpj_root_8",
        "ALTER TABLE contractors ADD COLUMN cnpj_root_8 TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "target_subject_kind",
        "ALTER TABLE algedonic_signals ADD COLUMN target_subject_kind TEXT NOT NULL DEFAULT 'public_service' CHECK (target_subject_kind IN ('public_service', 'public_facility', 'public_contract', 'concession_operator'))",
    )?;
    ensure_col(
        "algedonic_signals",
        "contract_id",
        "ALTER TABLE algedonic_signals ADD COLUMN contract_id TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "contractor_id",
        "ALTER TABLE algedonic_signals ADD COLUMN contractor_id TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "contractor_cnpj",
        "ALTER TABLE algedonic_signals ADD COLUMN contractor_cnpj TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "cnpj_root_8",
        "ALTER TABLE algedonic_signals ADD COLUMN cnpj_root_8 TEXT",
    )?;
    ensure_col(
        "algedonic_signals",
        "concession_id",
        "ALTER TABLE algedonic_signals ADD COLUMN concession_id TEXT",
    )?;
    ensure_col(
        "territory_rollup_snapshots",
        "intra_mun_sanitation_gap_ppm",
        "ALTER TABLE territory_rollup_snapshots ADD COLUMN intra_mun_sanitation_gap_ppm INTEGER",
    )?;
    ensure_col(
        "territory_rollup_snapshots",
        "favela_sanitation_gap_ppm",
        "ALTER TABLE territory_rollup_snapshots ADD COLUMN favela_sanitation_gap_ppm INTEGER",
    )?;
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_qsa_contractor_partner_unique
            ON contractor_partners_qsa(contractor_id, partner_doc_hash, reference_year);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_corroborations_signal_nullifier
            ON signal_corroborations(signal_id, action_nullifier)
            WHERE action_nullifier IS NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_attestations_signal_action_nullifier
            ON signal_community_attestations(signal_id, action_kind, action_nullifier)
            WHERE action_nullifier IS NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_s3star_subject_finding_nullifier
            ON s3star_witness_attestations(subject_key, finding_status, action_nullifier)
            WHERE action_nullifier IS NOT NULL;
        CREATE TABLE IF NOT EXISTS territory_stoch_snapshots (
            territory_id TEXT PRIMARY KEY REFERENCES territories(id) ON DELETE CASCADE,
            territory_name TEXT NOT NULL,
            territory_level TEXT NOT NULL,
            uf_code TEXT,
            level1_packed_byte INTEGER NOT NULL DEFAULT 0,
            reputation_verdict TEXT NOT NULL,
            leontief_floor_ppm INTEGER,
            official_score_ppm INTEGER,
            s_epi_ppm INTEGER,
            s_vital_ppm INTEGER,
            s_gov_ppm INTEGER,
            v_struct_ppm INTEGER,
            v_op_ppm INTEGER,
            critical_vital_alert INTEGER NOT NULL DEFAULT 0 CHECK (critical_vital_alert IN (0, 1)),
            opacity_alert INTEGER NOT NULL DEFAULT 0 CHECK (opacity_alert IN (0, 1)),
            blind_spot_warning INTEGER NOT NULL DEFAULT 0 CHECK (blind_spot_warning IN (0, 1)),
            computed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_level_score
            ON territory_stoch_snapshots(territory_level, official_score_ppm DESC, territory_name ASC);
        CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_uf_level
            ON territory_stoch_snapshots(uf_code, territory_level);
        CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_alerts
            ON territory_stoch_snapshots(critical_vital_alert DESC, opacity_alert DESC, territory_name ASC);
        CREATE TABLE IF NOT EXISTS federation_peers (
            node_id TEXT PRIMARY KEY,
            base_url TEXT NOT NULL,
            role TEXT NOT NULL,
            ed25519_pubkey_hex TEXT NOT NULL,
            mtls_fingerprint TEXT,
            status TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS federation_outbox_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            origin_node_id TEXT NOT NULL,
            origin_seq INTEGER NOT NULL,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            natural_key TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            actor_proof_json TEXT NOT NULL DEFAULT '{}',
            urgent INTEGER NOT NULL DEFAULT 0 CHECK (urgent IN (0, 1)),
            created_at TEXT NOT NULL,
            node_sig_hex TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_fed_outbox_origin
            ON federation_outbox_events(origin_node_id, origin_seq);
        CREATE INDEX IF NOT EXISTS idx_fed_outbox_urgent
            ON federation_outbox_events(urgent DESC, seq ASC);
        CREATE TABLE IF NOT EXISTS federation_peer_cursors (
            peer_node_id TEXT PRIMARY KEY,
            last_applied_seq INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS federation_applied_events (
            event_id TEXT PRIMARY KEY,
            origin_node_id TEXT NOT NULL,
            origin_seq INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_fed_applied_origin
            ON federation_applied_events(origin_node_id, origin_seq);",
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
pub fn seed_policy_domains(conn: &Connection) -> StoreResult<()> {
    let mut stmt = conn.prepare(
        "INSERT OR IGNORE INTO policy_domains (
            code, popular_label, loa_function_code, loa_subfunction_codes,
            pilot_priority, description
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for &(code, label, func, subfunc, prio, desc) in DEFAULT_POLICY_DOMAINS {
        stmt.execute(params![code, label, func, subfunc, prio, desc])?;
    }
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::{
        clamp_u64_option, init_identity_schema, init_schema, open_connection,
        open_identity_connection, open_readonly_connection, validate_sql_identifier,
    };
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_db_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "capiba-db-pragmas-test-{}-{nanos}.db",
            std::process::id()
        ))
    }

    #[test]
    fn clamps_sqlite_tuning_options_safely() {
        assert_eq!(clamp_u64_option(None, 2048, 512, 65_536), 2048);
        assert_eq!(clamp_u64_option(Some("  "), 2048, 512, 65_536), 2048);
        assert_eq!(clamp_u64_option(Some("abc"), 2048, 512, 65_536), 2048);
        assert_eq!(clamp_u64_option(Some("100"), 2048, 512, 65_536), 512);
        assert_eq!(clamp_u64_option(Some("999999"), 2048, 512, 65_536), 65_536);
        assert_eq!(clamp_u64_option(Some(" 4096 "), 2048, 512, 65_536), 4096);
    }

    #[test]
    fn open_connection_applies_memory_and_wal_pragmas() {
        let db_path = unique_temp_db_path();
        {
            let conn = open_connection(&db_path).expect("abre SQLite temporário");
            let cache_size: i64 = conn
                .query_row("PRAGMA cache_size;", [], |r| r.get(0))
                .expect("PRAGMA cache_size");
            let mmap_size: i64 = conn
                .query_row("PRAGMA mmap_size;", [], |r| r.get(0))
                .expect("PRAGMA mmap_size");
            let wal_autocheckpoint: i64 = conn
                .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
                .expect("PRAGMA wal_autocheckpoint");
            let journal_limit: i64 = conn
                .query_row("PRAGMA journal_size_limit;", [], |r| r.get(0))
                .expect("PRAGMA journal_size_limit");

            assert!(cache_size < 0);
            assert!(mmap_size >= 0);
            assert!(wal_autocheckpoint >= 100);
            assert!(journal_limit >= 1_048_576);
        }
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn open_readonly_connection_enforces_query_only_and_pragmas() {
        let db_path = unique_temp_db_path();
        {
            let conn = open_connection(&db_path).expect("abre SQLite RW");
            init_schema(&conn).expect("init_schema");
            conn.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00+00:00')",
                [],
            )
            .expect("seed territory");
        }
        {
            let ro = open_readonly_connection(&db_path).expect("abre SQLite RO");
            let query_only: i64 = ro
                .query_row("PRAGMA query_only;", [], |r| r.get(0))
                .expect("PRAGMA query_only");
            let mmap_size: i64 = ro
                .query_row("PRAGMA mmap_size;", [], |r| r.get(0))
                .expect("PRAGMA mmap_size");
            let cache_size: i64 = ro
                .query_row("PRAGMA cache_size;", [], |r| r.get(0))
                .expect("PRAGMA cache_size");
            let busy_timeout: i64 = ro
                .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
                .expect("PRAGMA busy_timeout");

            assert_eq!(query_only, 1);
            assert_eq!(mmap_size, 0);
            assert!(cache_size < 0);
            assert_eq!(busy_timeout, 5000);

            let count: i64 = ro
                .query_row("SELECT COUNT(*) FROM territories", [], |r| r.get(0))
                .expect("read query");
            assert_eq!(count, 1);

            assert!(
                ro.execute(
                    "INSERT INTO territories (id, parent_id, level, name, created_at)
                     VALUES ('x', NULL, 'country', 'X', '2026-01-01T00:00:00+00:00')",
                    []
                )
                .is_err()
            );
        }
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn init_schema_deduplicates_legacy_qsa_before_unique_index() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("open mem");
        conn.execute_batch(
            "CREATE TABLE contractors (
                id TEXT PRIMARY KEY,
                cnpj TEXT NOT NULL UNIQUE,
                legal_name TEXT NOT NULL,
                trade_name TEXT,
                entity_kind TEXT NOT NULL DEFAULT 'empresa_privada',
                source_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE contractor_partners_qsa (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                contractor_id TEXT NOT NULL REFERENCES contractors(id) ON DELETE CASCADE,
                partner_name TEXT NOT NULL,
                partner_doc_hash TEXT NOT NULL,
                role_description TEXT NOT NULL DEFAULT 'Sócio-Administrador',
                reference_year INTEGER NOT NULL,
                source_name TEXT NOT NULL DEFAULT 'Receita Federal QSA'
            );
            INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
            VALUES ('c1', '11.222.333/0001-81', 'Empresa X', 'RFB', '2026-01-01T00:00:00+00:00');
            INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
            VALUES
                ('c1', 'MARIA', 'hash-maria', 'Sócio-Administrador', 2026, 'RFB'),
                ('c1', 'MARIA', 'hash-maria', 'Sócio-Administrador', 2026, 'RFB');",
        )
        .expect("seed legacy qsa duplicates");

        init_schema(&conn).expect("init_schema migrates legacy qsa cleanly");

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM contractor_partners_qsa", [], |r| r.get(0))
            .expect("count qsa");
        assert_eq!(count, 1);

        assert!(
            conn.execute(
                "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
                 VALUES ('c1', 'MARIA', 'hash-maria', 'Sócio-Administrador', 2026, 'RFB')",
                [],
            )
            .is_err(),
            "duplicate insert must fail unique constraint"
        );
    }

    #[test]
    fn immutability_and_anti_capture_triggers_enforce_constraints() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init_schema");
        super::seed_policy_domains(&conn).expect("seed_policy_domains");

        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('t1', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, created_at) VALUES
                ('au-1', 'Secretaria 1', 'executive', 'secretariat_or_ministry', 'municipal', 1, '2026-01-01T00:00:00Z'),
                ('au-2', 'Secretaria 2', 'executive', 'secretariat_or_ministry', 'municipal', 1, '2026-01-01T00:00:00Z');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('org-1', 'Coletivo 1', 't1', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z');
             INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, summary, reporter_pseudonym_hash, created_at, updated_at) VALUES
                ('sig-1', 'CAP-0001', 't1', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-1', 3, 'Sinal 1', 'hash-1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                ('sig-2', 'CAP-0002', 't1', 'saude', 'service_or_infrastructure_gap', 'municipal', 'au-1', 3, 'Sinal 2', 'hash-2', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
             INSERT INTO signal_authority_targets (id, signal_id, authority_unit_id, raci_role, activation_stage, assignment_origin, added_by_org_id, status, created_at, updated_at) VALUES
                ('sat-matrix', 'sig-1', 'au-1', 'primary_executor', 1, 'matrix_rule', 'org-1', 'planned', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                ('sat-tse', 'sig-1', 'au-2', 'legislative_oversight', 2, 'tse_territorial_rule', NULL, 'planned', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                ('sat-org', 'sig-2', 'au-1', 'articulator_requester', 1, 'community_org_addition', 'org-1', 'planned', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
             INSERT INTO ledger_checkpoints (seq_start, seq_end, entry_count, merkle_root, last_entry_hash, created_at) VALUES
                (1, 5, 5, 'root-1', 'hash-5', '2026-01-01T00:00:00Z');
             INSERT INTO equivocation_certificates (id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref, certificate_json, payload_sha256, created_at) VALUES
                ('eq-1', 'authority', 'au-1', 't1', 'claim-a', 'claim-b', '{}', 'sha-eq-1', '2026-01-01T00:00:00Z');",
        )
        .expect("seed trigger fixtures");

        // 1. signal_authority_targets: UPDATE of status and added_by_org_id = NULL remains allowed
        conn.execute(
            "UPDATE signal_authority_targets SET added_by_org_id = NULL, status = 'active' WHERE id = 'sat-matrix'",
            [],
        )
        .expect("operational status + added_by_org_id = NULL must succeed");

        // 2. signal_authority_targets: UPDATE of protected fields fails for matrix_rule and tse_territorial_rule
        for (target_id, sql) in [
            ("sat-matrix", "UPDATE signal_authority_targets SET signal_id = 'sig-2' WHERE id = 'sat-matrix'"),
            ("sat-matrix", "UPDATE signal_authority_targets SET authority_unit_id = 'au-2' WHERE id = 'sat-matrix'"),
            ("sat-matrix", "UPDATE signal_authority_targets SET activation_stage = 3 WHERE id = 'sat-matrix'"),
            ("sat-matrix", "UPDATE signal_authority_targets SET assignment_origin = 'community_org_addition' WHERE id = 'sat-matrix'"),
            ("sat-tse", "UPDATE signal_authority_targets SET signal_id = 'sig-2' WHERE id = 'sat-tse'"),
            ("sat-tse", "UPDATE signal_authority_targets SET authority_unit_id = 'au-1' WHERE id = 'sat-tse'"),
            ("sat-tse", "UPDATE signal_authority_targets SET activation_stage = 4 WHERE id = 'sat-tse'"),
            ("sat-tse", "UPDATE signal_authority_targets SET assignment_origin = 'community_org_addition' WHERE id = 'sat-tse'"),
        ] {
            assert!(
                conn.execute(sql, []).is_err(),
                "protected UPDATE should abort for {target_id}: {sql}"
            );
        }

        // community_org_addition can be updated freely
        conn.execute(
            "UPDATE signal_authority_targets SET activation_stage = 2 WHERE id = 'sat-org'",
            [],
        )
        .expect("community_org_addition update allowed");

        // 3. ledger_checkpoints: append-only (UPDATE and DELETE forbidden)
        assert!(
            conn.execute(
                "UPDATE ledger_checkpoints SET merkle_root = 'forged' WHERE id = 1",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM ledger_checkpoints WHERE id = 1", [])
                .is_err()
        );

        // 4. equivocation_certificates: append-only (UPDATE e DELETE proibidos)
        assert!(
            conn.execute(
                "UPDATE equivocation_certificates SET claim_a_ref = 'forged' WHERE id = 'eq-1'",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM equivocation_certificates WHERE id = 'eq-1'", [])
                .is_err()
        );

        // 5. temporal_vault_seals: append-only WORM (UPDATE e DELETE proibidos)
        conn.execute(
            "INSERT INTO temporal_vault_seals (id, evidence_sha256, territory_id, category, sealing_pubkey_hex, sealing_signature_hex, receipt_json, receipt_sha256, ledger_seq, created_at)
             VALUES ('vs-1', 'ev-sha', 't1', 'saude', 'pk', 'sig', '{}', 'rsha', 1, '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("insert vault seal");
        assert!(
            conn.execute(
                "UPDATE temporal_vault_seals SET receipt_sha256 = 'forged' WHERE id = 'vs-1'",
                []
            )
            .is_err(),
            "WORM trigger must block UPDATE on temporal_vault_seals"
        );
        assert!(
            conn.execute("DELETE FROM temporal_vault_seals WHERE id = 'vs-1'", [])
                .is_err(),
            "WORM trigger must block DELETE on temporal_vault_seals"
        );
    }

    #[test]
    fn validate_sql_identifier_accepts_safe_and_rejects_injection() {
        assert_eq!(
            validate_sql_identifier("citizen_accounts").unwrap(),
            "citizen_accounts"
        );
        assert_eq!(validate_sql_identifier("_tmp_1").unwrap(), "_tmp_1");
        assert!(validate_sql_identifier("").is_err());
        assert!(validate_sql_identifier("1abc").is_err());
        assert!(validate_sql_identifier("users; DROP TABLE users").is_err());
        assert!(validate_sql_identifier("users\"--").is_err());
        assert!(validate_sql_identifier(&"a".repeat(129)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn identity_db_and_sidecars_enforce_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "capiba_id_perm_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let id_path = dir.join("capiba_identity.db");

        let conn = open_identity_connection(&id_path).expect("open id");
        init_identity_schema(&conn).expect("init id schema");

        let db_mode = std::fs::metadata(&id_path)
            .expect("db meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600);

        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", id_path.display()));
            if sidecar.exists() {
                let sc_mode = std::fs::metadata(&sidecar)
                    .expect("sidecar meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(sc_mode, 0o600, "sidecar {suffix} must be 0o600");
            }
        }

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_triggers_block_territory_cycles_and_raci_update_to_analytical() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("init");
        let now = "2026-01-01T00:00:00Z";
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
                ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z'),
                ('ter_reg_macro_ne', NULL, 'macroregion', 'Nordeste', '2026-01-01T00:00:00Z'),
                ('ter_rgi_ime_260001', NULL, 'immediate_region', 'RGI Recife', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at) VALUES
                ('au-exec', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, 1, 15, '2026-01-01T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES ('au-exec', 'br-pe-rec');
             INSERT INTO algedonic_signals (
                id, protocol_code, territory_id, policy_domain_code, demand_nature,
                federative_sphere, primary_authority_unit_id, severity, summary,
                reporter_pseudonym_hash, created_at, updated_at
             ) VALUES (
                'sig-1', 'CAP-2026-AABBCC', 'br-pe-rec', 'saude', 'service_or_infrastructure_gap',
                'municipal', 'au-exec', 4, 'Falta de água', 'rep-1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
             );",
        )
        .expect("seed");

        // Depth >= 2 ancestry cycle (br.parent_id = br-pe-rec) MUST abort
        assert!(
            conn.execute("UPDATE territories SET parent_id = 'br-pe-rec' WHERE id = 'br'", [])
                .is_err(),
            "depth >= 2 territory cycle must be rejected by trigger"
        );
        // Valid non-cycle update works
        conn.execute(
            "UPDATE territories SET name = 'Brasil (República)' WHERE id = 'br'",
            [],
        )
        .expect("non-cycle update allowed");

        // BEFORE UPDATE OF territory_id on algedonic_signals -> analytical level MUST abort
        assert!(
            conn.execute(
                "UPDATE algedonic_signals SET territory_id = 'ter_reg_macro_ne' WHERE id = 'sig-1'",
                [],
            )
            .is_err(),
            "BEFORE UPDATE OF territory_id to macroregion must abort on algedonic_signals"
        );

        // BEFORE UPDATE OF territory_id on authority_territories -> analytical level MUST abort
        assert!(
            conn.execute(
                "UPDATE authority_territories SET territory_id = 'ter_rgi_ime_260001' WHERE authority_unit_id = 'au-exec'",
                [],
            )
            .is_err(),
            "BEFORE UPDATE OF territory_id to immediate_region must abort on authority_territories"
        );

        let mig: String = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = '0003_patch_p0_hardening'",
                [],
                |r| r.get(0),
            )
            .expect("0003_patch_p0_hardening migration recorded");
        assert_eq!(mig, "0003_patch_p0_hardening");
        let _ = now;
    }
}
