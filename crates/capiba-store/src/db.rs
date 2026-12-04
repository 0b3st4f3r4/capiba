//! Inicialização do SQLite (`bundled`, modo WAL) sobre `sql/schema.sql` e catálogo LOA.

use std::path::Path;

pub use rusqlite::Connection;
use rusqlite::params;

use crate::error::StoreResult;

pub const SCHEMA_SQL: &str = include_str!("../../../sql/schema.sql");
pub const IDENTITY_SCHEMA_SQL: &str = include_str!("../../../sql/identity_schema.sql");

/// 10 Macrocampos alinhados às Funções Orçamentárias oficiais (Portaria MOG nº 42/1999).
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
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
    if path.to_str() != Some(":memory:") {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
    }
    Ok(conn)
}

pub fn open_identity_connection(path: &Path) -> StoreResult<Connection> {
    let conn = open_connection(path)?;
    #[cfg(unix)]
    if path.to_str() != Some(":memory:") {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            crate::error::StoreError::Crypto(format!(
                "Falha ao aplicar permissão 0o600 no banco de identidade: {e}"
            ))
        })?;
    }
    Ok(conn)
}

pub fn init_identity_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(IDENTITY_SCHEMA_SQL)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(())
}

pub fn init_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(SCHEMA_SQL)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    ensure_idempotent_columns(conn)?;
    migrate_table_rebuilds(conn)?;
    seed_policy_domains(conn)?;
    Ok(())
}

fn migrate_table_rebuilds(conn: &Connection) -> StoreResult<()> {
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

    if !needs_prov_rebuild && !needs_s3star_rebuild {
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
                CREATE INDEX IF NOT EXISTS idx_s3star_facility ON field_audits_s3star(facility_id);"
            );
            tx.execute_batch(&rebuild_sql)?;
        }

        tx.commit()?;
        Ok(())
    })();

    if conn.is_autocommit() && prev_fk != 0 {
        let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    }
    res
}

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
    Ok(())
}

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
