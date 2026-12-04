//! Inicialização do SQLite (`bundled`, modo WAL) sobre `sql/schema.sql` e catálogo LOA.

use std::path::Path;

pub use rusqlite::Connection;
use rusqlite::params;

use crate::error::StoreResult;

pub const SCHEMA_SQL: &str = include_str!("../../../sql/schema.sql");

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

pub fn init_schema(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(SCHEMA_SQL)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    ensure_idempotent_columns(conn)?;
    seed_policy_domains(conn)?;
    Ok(())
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
