#![forbid(unsafe_code)]

//! Unified dual-SQL layer (`CivicSqlDb`) over SQLite (`rusqlite`) and PostgreSQL
//! (`deadpool-postgres` / `tokio-postgres`).
//!
//! Provides portable parameters ([`SqlParam`]), portable materialized rows ([`SqlRow`]),
//! transactions ([`SqlTx`]), and a deterministic translator from `?1, ?2, ...` placeholders to
//! `$1, $2, ...` preserving string literals `'...'`, identifiers `"..."`, and SQL comments.

#[cfg(feature = "sqlite")]
use std::path::Path;
#[cfg(feature = "sqlite")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "sqlite")]
use rusqlite::{Connection, ToSql as RusqliteToSql, types::ToSqlOutput, types::ValueRef};

#[cfg(feature = "sqlite")]
use crate::db::{init_schema as init_sqlite_schema, open_connection, open_readonly_connection};
use crate::error::{StoreError, StoreResult};

#[cfg(feature = "postgres")]
use std::sync::OnceLock;

#[cfg(feature = "postgres")]
use deadpool_postgres::Pool;

#[cfg(feature = "postgres")]
use crate::postgres_adapter::{build_pg_pool, init_pg_civic_schema, pg_err};

#[cfg(feature = "postgres")]
fn pg_sql_err(context: &str, err: tokio_postgres::Error) -> StoreError {
    if let Some(db_err) = err.as_db_error() {
        let code = db_err.code().code();
        let detail = db_err.detail().unwrap_or("");
        let formatted = if detail.is_empty() {
            format!("PostgreSQL ({context}): {} ({code})", db_err.message())
        } else {
            format!(
                "PostgreSQL ({context}): {} ({code}) - {detail}",
                db_err.message()
            )
        };
        match code {
            "23505" => StoreError::Conflict(formatted),
            "23502" | "23503" | "23514" | "22P02" => StoreError::BadRequest(formatted),
            _ => StoreError::Database(formatted),
        }
    } else {
        pg_err(context, err)
    }
}

#[cfg(feature = "postgres")]
fn pg_sync_runtime() -> StoreResult<&'static tokio::runtime::Runtime> {
    static PG_SYNC_RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    let res = PG_SYNC_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("capiba-pg-sql-sync")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    });
    match res {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(StoreError::BadRequest(format!(
            "Falha ao inicializar runtime Tokio auxiliar para CivicSqlDb: {msg}"
        ))),
    }
}

#[cfg(feature = "postgres")]
async fn run_pg_async<F, Fut, T>(pool: &Pool, f: F) -> StoreResult<T>
where
    F: FnOnce(Pool) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = StoreResult<T>> + Send + 'static,
    T: Send + 'static,
{
    let handle = tokio::runtime::Handle::current();
    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
        let rt = pg_sync_runtime()?;
        let pool_owned = pool.clone();
        rt.spawn(async move { f(pool_owned).await })
            .await
            .map_err(|e| StoreError::BadRequest(format!("Erro de tarefa auxiliar PG: {e}")))?
    } else {
        f(pool.clone()).await
    }
}

#[cfg(feature = "postgres")]
fn block_on_pg<F, T>(fut: F) -> StoreResult<T>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Err(_) => Ok(pg_sync_runtime()?.block_on(fut)),
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
        }
        Ok(_) => {
            let rt = pg_sync_runtime()?;
            std::thread::scope(|scope| {
                scope
                    .spawn(move || rt.block_on(fut))
                    .join()
                    .map_err(|_| {
                        StoreError::BadRequest(String::from(
                            "Panic em thread auxiliar de execução PostgreSQL.",
                        ))
                    })
            })
        }
    }
}

/// Portable SQL parameter between SQLite and PostgreSQL.
#[derive(Clone, Debug, PartialEq)]
pub enum SqlParam {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
}

impl From<i64> for SqlParam {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for SqlParam {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<usize> for SqlParam {
    fn from(v: usize) -> Self {
        Self::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<f64> for SqlParam {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<String> for SqlParam {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for SqlParam {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<&String> for SqlParam {
    fn from(v: &String) -> Self {
        Self::Text(v.clone())
    }
}

impl From<bool> for SqlParam {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl<T: Into<SqlParam>> From<Option<T>> for SqlParam {
    fn from(opt: Option<T>) -> Self {
        match opt {
            Some(v) => v.into(),
            None => Self::Null,
        }
    }
}

#[cfg(feature = "sqlite")]
impl RusqliteToSql for SqlParam {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        let out = match self {
            Self::Null => ToSqlOutput::Owned(rusqlite::types::Value::Null),
            Self::Int(v) => ToSqlOutput::Owned(rusqlite::types::Value::Integer(*v)),
            Self::Float(v) => ToSqlOutput::Owned(rusqlite::types::Value::Real(*v)),
            Self::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Self::Bool(b) => {
                ToSqlOutput::Owned(rusqlite::types::Value::Integer(if *b { 1 } else { 0 }))
            }
        };
        Ok(out)
    }
}

#[cfg(feature = "postgres")]
impl tokio_postgres::types::ToSql for SqlParam {
    fn to_sql(
        &self,
        ty: &tokio_postgres::types::Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> Result<tokio_postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        use tokio_postgres::types::{IsNull, Type};
        match self {
            Self::Null => Ok(IsNull::Yes),
            Self::Int(v) => match *ty {
                Type::INT2 => i16::try_from(*v)?.to_sql_checked(ty, out),
                Type::INT4 => i32::try_from(*v)?.to_sql_checked(ty, out),
                Type::INT8 => v.to_sql_checked(ty, out),
                Type::FLOAT4 => (*v as f32).to_sql_checked(ty, out),
                Type::FLOAT8 => (*v as f64).to_sql_checked(ty, out),
                Type::BOOL => (*v != 0).to_sql_checked(ty, out),
                _ => v.to_sql_checked(ty, out),
            },
            Self::Float(v) => match *ty {
                Type::FLOAT4 => (*v as f32).to_sql_checked(ty, out),
                _ => v.to_sql_checked(ty, out),
            },
            Self::Text(s) => s.to_sql_checked(ty, out),
            Self::Bool(b) => match *ty {
                Type::INT2 => (if *b { 1_i16 } else { 0_i16 }).to_sql_checked(ty, out),
                Type::INT4 => (if *b { 1_i32 } else { 0_i32 }).to_sql_checked(ty, out),
                Type::INT8 => (if *b { 1_i64 } else { 0_i64 }).to_sql_checked(ty, out),
                _ => b.to_sql_checked(ty, out),
            },
        }
    }

    fn accepts(_ty: &tokio_postgres::types::Type) -> bool {
        true
    }

    tokio_postgres::types::to_sql_checked!();
}

/// Materialized column value from SQLite or PostgreSQL.
#[derive(Clone, Debug, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Bytes(Vec<u8>),
}

/// Helper trait for typed reading via [`SqlRow::get`].
pub trait FromSqlValue: Sized {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self>;
}

impl FromSqlValue for i64 {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Int(v) => Ok(*v),
            SqlValue::Bool(b) => Ok(if *b { 1 } else { 0 }),
            other => Err(StoreError::BadRequest(format!(
                "Coluna '{col}' incompatível com i64: {other:?}"
            ))),
        }
    }
}

impl FromSqlValue for i32 {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        let v = i64::from_sql_value(val, col)?;
        Self::try_from(v).map_err(|_| {
            StoreError::BadRequest(format!("Valor {v} da coluna '{col}' excede limites de i32"))
        })
    }
}

impl FromSqlValue for f64 {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Float(v) => Ok(*v),
            SqlValue::Int(v) => Ok(*v as f64),
            other => Err(StoreError::BadRequest(format!(
                "Coluna '{col}' incompatível com f64: {other:?}"
            ))),
        }
    }
}

impl FromSqlValue for bool {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Bool(b) => Ok(*b),
            SqlValue::Int(v) => Ok(*v != 0),
            SqlValue::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "t" | "yes" | "y" => Ok(true),
                "0" | "false" | "f" | "no" | "n" => Ok(false),
                _ => Err(StoreError::BadRequest(format!(
                    "Texto inválido para bool na coluna '{col}': '{s}'"
                ))),
            },
            other => Err(StoreError::BadRequest(format!(
                "Coluna '{col}' incompatível com bool: {other:?}"
            ))),
        }
    }
}

impl FromSqlValue for String {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Text(s) => Ok(s.clone()),
            other => Err(StoreError::BadRequest(format!(
                "Coluna '{col}' incompatível com String: {other:?}"
            ))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Bytes(b) => Ok(b.clone()),
            SqlValue::Text(s) => Ok(s.as_bytes().to_vec()),
            other => Err(StoreError::BadRequest(format!(
                "Coluna '{col}' incompatível com Vec<u8>: {other:?}"
            ))),
        }
    }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(val: &SqlValue, col: &str) -> StoreResult<Self> {
        match val {
            SqlValue::Null => Ok(None),
            other => T::from_sql_value(other, col).map(Some),
        }
    }
}

#[cfg(feature = "postgres")]
struct RawPgUtf8(Option<String>);

#[cfg(feature = "postgres")]
impl<'a> tokio_postgres::types::FromSql<'a> for RawPgUtf8 {
    fn from_sql(
        _ty: &tokio_postgres::types::Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        let s = std::str::from_utf8(raw)?.to_owned();
        Ok(Self(Some(s)))
    }

    fn from_sql_null(
        _ty: &tokio_postgres::types::Type,
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self(None))
    }

    fn accepts(_ty: &tokio_postgres::types::Type) -> bool {
        true
    }
}

#[cfg(feature = "postgres")]
struct RawPgJson(Option<String>);

#[cfg(feature = "postgres")]
impl<'a> tokio_postgres::types::FromSql<'a> for RawPgJson {
    fn from_sql(
        ty: &tokio_postgres::types::Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        let slice = if *ty == tokio_postgres::types::Type::JSONB {
            if raw.first().copied() == Some(1) {
                &raw[1..]
            } else {
                raw
            }
        } else {
            raw
        };
        let s = std::str::from_utf8(slice)?.to_owned();
        Ok(Self(Some(s)))
    }

    fn from_sql_null(
        _ty: &tokio_postgres::types::Type,
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self(None))
    }

    fn accepts(ty: &tokio_postgres::types::Type) -> bool {
        matches!(
            *ty,
            tokio_postgres::types::Type::JSON | tokio_postgres::types::Type::JSONB
        )
    }
}

/// Materialized SQL row with portable getters across SQLite and PostgreSQL.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SqlRow {
    columns: Vec<(String, SqlValue)>,
}

impl SqlRow {
    #[must_use]
    pub fn len(&self) -> usize {
        self.columns.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }

    #[must_use]
    pub fn column_names(&self) -> Vec<&str> {
        self.columns.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[cfg(feature = "sqlite")]
    pub fn from_rusqlite_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let col_count = row.as_ref().column_count();
        let mut columns = Vec::with_capacity(col_count);
        for i in 0..col_count {
            let name = row.as_ref().column_name(i).unwrap_or("").to_owned();
            let val = match row.get_ref(i)? {
                ValueRef::Null => SqlValue::Null,
                ValueRef::Integer(v) => SqlValue::Int(v),
                ValueRef::Real(v) => SqlValue::Float(v),
                ValueRef::Text(bytes) => {
                    SqlValue::Text(String::from_utf8_lossy(bytes).into_owned())
                }
                ValueRef::Blob(bytes) => SqlValue::Bytes(bytes.to_vec()),
            };
            columns.push((name, val));
        }
        Ok(Self { columns })
    }

    #[cfg(feature = "postgres")]
    pub fn from_pg_row(row: &tokio_postgres::Row) -> StoreResult<Self> {
        use tokio_postgres::types::Type;

        let mut columns = Vec::with_capacity(row.len());
        for (i, col) in row.columns().iter().enumerate() {
            let name = col.name().to_owned();
            let ty = col.type_();
            let val = match *ty {
                Type::BOOL => match row
                    .try_get::<_, Option<bool>>(i)
                    .map_err(|e| pg_err("row_bool", e))?
                {
                    Some(b) => SqlValue::Bool(b),
                    None => SqlValue::Null,
                },
                Type::INT2 => match row
                    .try_get::<_, Option<i16>>(i)
                    .map_err(|e| pg_err("row_int2", e))?
                {
                    Some(v) => SqlValue::Int(i64::from(v)),
                    None => SqlValue::Null,
                },
                Type::INT4 => match row
                    .try_get::<_, Option<i32>>(i)
                    .map_err(|e| pg_err("row_int4", e))?
                {
                    Some(v) => SqlValue::Int(i64::from(v)),
                    None => SqlValue::Null,
                },
                Type::INT8 => match row
                    .try_get::<_, Option<i64>>(i)
                    .map_err(|e| pg_err("row_int8", e))?
                {
                    Some(v) => SqlValue::Int(v),
                    None => SqlValue::Null,
                },
                Type::OID => match row
                    .try_get::<_, Option<u32>>(i)
                    .map_err(|e| pg_err("row_oid", e))?
                {
                    Some(v) => SqlValue::Int(i64::from(v)),
                    None => SqlValue::Null,
                },
                Type::FLOAT4 => match row
                    .try_get::<_, Option<f32>>(i)
                    .map_err(|e| pg_err("row_float4", e))?
                {
                    Some(v) => SqlValue::Float(f64::from(v)),
                    None => SqlValue::Null,
                },
                Type::FLOAT8 => match row
                    .try_get::<_, Option<f64>>(i)
                    .map_err(|e| pg_err("row_float8", e))?
                {
                    Some(v) => SqlValue::Float(v),
                    None => SqlValue::Null,
                },
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                    match row
                        .try_get::<_, Option<String>>(i)
                        .map_err(|e| pg_err("row_text", e))?
                    {
                        Some(s) => SqlValue::Text(s),
                        None => SqlValue::Null,
                    }
                }
                Type::BYTEA => match row
                    .try_get::<_, Option<Vec<u8>>>(i)
                    .map_err(|e| pg_err("row_bytea", e))?
                {
                    Some(b) => SqlValue::Bytes(b),
                    None => SqlValue::Null,
                },
                Type::JSON | Type::JSONB => match row
                    .try_get::<_, RawPgJson>(i)
                    .map_err(|e| pg_err("row_json", e))?
                    .0
                {
                    Some(s) => SqlValue::Text(s),
                    None => SqlValue::Null,
                },
                _ => match row
                    .try_get::<_, RawPgUtf8>(i)
                    .map_err(|e| pg_err("row_fallback", e))?
                    .0
                {
                    Some(s) => SqlValue::Text(s),
                    None => SqlValue::Null,
                },
            };
            columns.push((name, val));
        }
        Ok(Self { columns })
    }

    pub fn get_value(&self, idx: usize) -> StoreResult<&SqlValue> {
        self.columns
            .get(idx)
            .map(|(_, v)| v)
            .ok_or_else(|| StoreError::BadRequest(format!("Índice de coluna SQL inválido: {idx}")))
    }

    pub fn get_value_by_name(&self, name: &str) -> StoreResult<&SqlValue> {
        self.columns
            .iter()
            .find(|(col, _)| col == name)
            .map(|(_, v)| v)
            .ok_or_else(|| StoreError::BadRequest(format!("Coluna SQL não encontrada: '{name}'")))
    }

    pub fn get<T: FromSqlValue>(&self, idx: usize) -> StoreResult<T> {
        let (col, val) = self.columns.get(idx).ok_or_else(|| {
            StoreError::BadRequest(format!("Índice de coluna SQL inválido: {idx}"))
        })?;
        T::from_sql_value(val, col)
    }

    pub fn get_by_name<T: FromSqlValue>(&self, name: &str) -> StoreResult<T> {
        let val = self.get_value_by_name(name)?;
        T::from_sql_value(val, name)
    }

    pub fn get_i64(&self, idx: usize) -> StoreResult<i64> {
        self.get::<i64>(idx)
    }

    pub fn get_opt_i64(&self, idx: usize) -> StoreResult<Option<i64>> {
        self.get::<Option<i64>>(idx)
    }

    pub fn get_i32(&self, idx: usize) -> StoreResult<i32> {
        self.get::<i32>(idx)
    }

    pub fn get_opt_i32(&self, idx: usize) -> StoreResult<Option<i32>> {
        self.get::<Option<i32>>(idx)
    }

    pub fn get_f64(&self, idx: usize) -> StoreResult<f64> {
        self.get::<f64>(idx)
    }

    pub fn get_opt_f64(&self, idx: usize) -> StoreResult<Option<f64>> {
        self.get::<Option<f64>>(idx)
    }

    pub fn get_bool(&self, idx: usize) -> StoreResult<bool> {
        self.get::<bool>(idx)
    }

    pub fn get_opt_bool(&self, idx: usize) -> StoreResult<Option<bool>> {
        self.get::<Option<bool>>(idx)
    }

    pub fn get_string(&self, idx: usize) -> StoreResult<String> {
        self.get::<String>(idx)
    }

    pub fn get_opt_string(&self, idx: usize) -> StoreResult<Option<String>> {
        self.get::<Option<String>>(idx)
    }

    pub fn get_bytes(&self, idx: usize) -> StoreResult<Vec<u8>> {
        self.get::<Vec<u8>>(idx)
    }

    pub fn get_opt_bytes(&self, idx: usize) -> StoreResult<Option<Vec<u8>>> {
        self.get::<Option<Vec<u8>>>(idx)
    }
}

/// Translates SQLite-style placeholders (`?1`, `?2`, ..., `?10`, `?11`, or positional `?`)
/// to PostgreSQL placeholders (`$1`, `$2`, ..., `$10`, `$11`), preserving:
/// - string literals `'...'` (including `''` escapes);
/// - delimited identifiers `"..."` (including `""` escapes);
/// - comments `-- ...` and `/* ... */`;
/// - dollar-quoted literals `$tag$...$tag$`.
#[must_use]
pub fn translate_sqlite_placeholders_to_pg(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 8);
    let mut i = 0usize;
    let mut next_auto_idx = 1usize;

    while i < len {
        let b = bytes[i];

        // String literal `'...'` (with `''` escape)
        if b == b'\'' {
            out.push('\'');
            i += 1;
            while i < len {
                let ch = sql[i..].chars().next().unwrap_or('\'');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\'' {
                    if i < len && bytes[i] == b'\'' {
                        out.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Quoted identifier `"..."` (with `""` escape)
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < len {
                let ch = sql[i..].chars().next().unwrap_or('"');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '"' {
                    if i < len && bytes[i] == b'"' {
                        out.push('"');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len {
                let ch = sql[i..].chars().next().unwrap_or('\n');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\n' {
                    break;
                }
            }
            continue;
        }

        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.push_str("/*");
            i += 2;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    out.push_str("*/");
                    i += 2;
                    break;
                }
                let ch = sql[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        // Dollar-quoted literal `$$...$$` or `$tag$...$tag$`
        if b == b'$'
            && let Some((tag, after_open)) = parse_dollar_tag(bytes, i)
        {
            out.push_str(tag);
            i = after_open;
            if let Some(rel_end) = sql[i..].find(tag) {
                let end_idx = i + rel_end + tag.len();
                out.push_str(&sql[i..end_idx]);
                i = end_idx;
            } else {
                out.push_str(&sql[i..]);
                i = len;
            }
            continue;
        }

        // Placeholder `?N` or bare `?`
        if b == b'?' {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 {
                let digits = &sql[i + 1..j];
                out.push('$');
                out.push_str(digits);
                if let Ok(n) = digits.parse::<usize>() {
                    next_auto_idx = next_auto_idx.max(n.saturating_add(1));
                }
                i = j;
            } else {
                out.push('$');
                out.push_str(&next_auto_idx.to_string());
                next_auto_idx = next_auto_idx.saturating_add(1);
                i += 1;
            }
            continue;
        }

        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn parse_dollar_tag(bytes: &[u8], start: usize) -> Option<(&str, usize)> {
    if bytes.get(start).copied() != Some(b'$') {
        return None;
    }
    let len = bytes.len();
    if start + 1 >= len {
        return None;
    }
    if bytes[start + 1] == b'$' {
        let tag = std::str::from_utf8(&bytes[start..start + 2]).ok()?;
        return Some((tag, start + 2));
    }
    let first = bytes[start + 1];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut j = start + 2;
    while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j < len && bytes[j] == b'$' {
        let tag = std::str::from_utf8(&bytes[start..=j]).ok()?;
        return Some((tag, j + 1));
    }
    None
}

#[cfg(feature = "sqlite")]
fn sqlite_execute_conn(conn: &Connection, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
    let mut stmt = conn.prepare_cached(sql)?;
    let changed = stmt.execute(rusqlite::params_from_iter(params.iter()))?;
    Ok(u64::try_from(changed).unwrap_or(0))
}

#[cfg(feature = "sqlite")]
fn sqlite_query_conn(
    conn: &Connection,
    sql: &str,
    params: &[SqlParam],
) -> StoreResult<Vec<SqlRow>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(params.iter()),
            SqlRow::from_rusqlite_row,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Active transaction handle in [`CivicSqlDb::in_transaction`].
pub enum SqlTx<'a> {
    #[cfg(feature = "sqlite")]
    Sqlite {
        tx: &'a rusqlite::Transaction<'a>,
        read_only: bool,
    },
    #[cfg(feature = "postgres")]
    Postgres {
        client: &'a deadpool_postgres::Object,
        read_only: bool,
    },
}

impl SqlTx<'_> {
    #[must_use]
    pub fn is_postgres(&self) -> bool {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => false,
            #[cfg(feature = "postgres")]
            Self::Postgres { .. } => true,
        }
    }

    pub fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { tx, read_only } => {
                if *read_only {
                    return Err(read_only_err());
                }
                sqlite_execute_conn(tx, sql, params)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { client, read_only } => {
                if *read_only {
                    return Err(read_only_err());
                }
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                    .iter()
                    .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                    .collect();
                block_on_pg(client.execute(&pg_sql, &refs))?
                    .map_err(|e| pg_sql_err("tx_execute", e))
            }
        }
    }

    pub fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { tx, .. } => sqlite_query_conn(tx, sql, params),
            #[cfg(feature = "postgres")]
            Self::Postgres { client, .. } => {
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                    .iter()
                    .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                    .collect();
                let pg_rows = block_on_pg(client.query(&pg_sql, &refs))?
                    .map_err(|e| pg_sql_err("tx_query", e))?;
                pg_rows.iter().map(SqlRow::from_pg_row).collect()
            }
        }
    }

    pub fn query_opt(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        let rows = self.query_rows(sql, params)?;
        single_opt_row(rows)
    }
}

fn read_only_err() -> StoreError {
    StoreError::Auth {
        status: 403,
        message: String::from(
            "Operação de escrita recusada em conexão somente-leitura (read_only).",
        ),
    }
}

pub fn single_opt_row(rows: Vec<SqlRow>) -> StoreResult<Option<SqlRow>> {
    if rows.len() > 1 {
        return Err(StoreError::BadRequest(format!(
            "query_opt esperava no máximo 1 linha, retornou {}",
            rows.len()
        )));
    }
    Ok(rows.into_iter().next())
}

/// Common synchronous SQL execution interface for [`CivicSqlDb`], [`SqlTx`], and [`SqliteConnRef`].
pub trait SqlExec {
    fn is_postgres(&self) -> bool;
    fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64>;
    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>>;
    fn query_opt(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        let rows = self.query_rows(sql, params)?;
        single_opt_row(rows)
    }
}

/// Lightweight adapter over `&rusqlite::Connection` for delegating legacy wrappers.
#[cfg(feature = "sqlite")]
pub struct SqliteConnRef<'a>(pub &'a Connection);

#[cfg(feature = "sqlite")]
impl SqlExec for SqliteConnRef<'_> {
    fn is_postgres(&self) -> bool {
        false
    }

    fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        sqlite_execute_conn(self.0, sql, params)
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        sqlite_query_conn(self.0, sql, params)
    }
}

impl SqlExec for SqlTx<'_> {
    fn is_postgres(&self) -> bool {
        SqlTx::is_postgres(self)
    }

    fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        SqlTx::execute(self, sql, params)
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        SqlTx::query_rows(self, sql, params)
    }

    fn query_opt(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        SqlTx::query_opt(self, sql, params)
    }
}

impl SqlExec for CivicSqlDb {
    fn is_postgres(&self) -> bool {
        CivicSqlDb::is_postgres(self)
    }

    fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        CivicSqlDb::execute(self, sql, params)
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        CivicSqlDb::query_rows(self, sql, params)
    }

    fn query_opt(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        CivicSqlDb::query_opt(self, sql, params)
    }
}

/// Portable SQL connection/pool across SQLite (`rusqlite`) and PostgreSQL (`deadpool-postgres`).
#[derive(Clone)]
pub enum CivicSqlDb {
    #[cfg(feature = "sqlite")]
    Sqlite {
        conn: Arc<Mutex<Connection>>,
        read_only: bool,
    },
    #[cfg(feature = "postgres")]
    Postgres { pool: Pool, read_only: bool },
}

impl std::fmt::Debug for CivicSqlDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { read_only, .. } => f
                .debug_struct("CivicSqlDb::Sqlite")
                .field("read_only", read_only)
                .finish(),
            #[cfg(feature = "postgres")]
            Self::Postgres { read_only, .. } => f
                .debug_struct("CivicSqlDb::Postgres")
                .field("read_only", read_only)
                .finish(),
        }
    }
}

impl CivicSqlDb {
    #[cfg(feature = "sqlite")]
    pub fn open_sqlite(path: &Path) -> StoreResult<Self> {
        let conn = open_connection(path)?;
        Ok(Self::Sqlite {
            conn: Arc::new(Mutex::new(conn)),
            read_only: false,
        })
    }

    #[cfg(feature = "sqlite")]
    pub fn open_identity_sqlite(path: &Path) -> StoreResult<Self> {
        let conn = crate::db::open_identity_connection(path)?;
        Ok(Self::Sqlite {
            conn: Arc::new(Mutex::new(conn)),
            read_only: false,
        })
    }

    #[cfg(feature = "sqlite")]
    pub fn open_sqlite_readonly(path: &Path) -> StoreResult<Self> {
        let conn = open_readonly_connection(path)?;
        Ok(Self::Sqlite {
            conn: Arc::new(Mutex::new(conn)),
            read_only: true,
        })
    }

    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn from_sqlite_connection(conn: Connection) -> Self {
        Self::Sqlite {
            conn: Arc::new(Mutex::new(conn)),
            read_only: false,
        }
    }

    #[cfg(feature = "postgres")]
    pub fn connect_postgres(url: &str) -> StoreResult<Self> {
        let pool = build_pg_pool(url)?;
        Ok(Self::Postgres {
            pool,
            read_only: false,
        })
    }

    #[cfg(feature = "postgres")]
    pub fn connect_postgres_with_mode(url: &str, read_only: bool) -> StoreResult<Self> {
        let pool = build_pg_pool(url)?;
        Ok(Self::Postgres { pool, read_only })
    }

    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn from_pg_pool(pool: Pool, read_only: bool) -> Self {
        Self::Postgres { pool, read_only }
    }

    #[must_use]
    pub fn is_postgres(&self) -> bool {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => false,
            #[cfg(feature = "postgres")]
            Self::Postgres { .. } => true,
        }
    }

    #[must_use]
    pub fn is_read_only(&self) -> bool {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { read_only, .. } => *read_only,
            #[cfg(feature = "postgres")]
            Self::Postgres { read_only, .. } => *read_only,
        }
    }

    /// Executes a query directly on `&rusqlite::Connection` without requiring ownership.
    #[cfg(feature = "sqlite")]
    pub fn query_rows_on_sqlite(
        conn: &Connection,
        sql: &str,
        params: &[SqlParam],
    ) -> StoreResult<Vec<SqlRow>> {
        sqlite_query_conn(conn, sql, params)
    }

    pub fn init_schema(&self) -> StoreResult<()> {
        if self.is_read_only() {
            return Err(read_only_err());
        }
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                init_sqlite_schema(&guard)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => block_on_pg(async {
                let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                init_pg_civic_schema(&client).await
            })?,
        }
    }

    pub async fn init_schema_async(&self) -> StoreResult<()> {
        if self.is_read_only() {
            return Err(read_only_err());
        }
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().map_err(|_| {
                        StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                    })?;
                    init_sqlite_schema(&guard)
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro de tarefa SQLite: {e}")))?
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                run_pg_async(pool, |pool| async move {
                    let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                    init_pg_civic_schema(&client).await
                })
                .await
            }
        }
    }

    pub fn execute(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        if self.is_read_only() {
            return Err(read_only_err());
        }
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                sqlite_execute_conn(&guard, sql, params)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                block_on_pg(async {
                    let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                        .iter()
                        .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                        .collect();
                    client
                        .execute(&pg_sql, &refs)
                        .await
                        .map_err(|e| pg_sql_err("execute", e))
                })?
            }
        }
    }

    pub async fn execute_async(&self, sql: &str, params: &[SqlParam]) -> StoreResult<u64> {
        if self.is_read_only() {
            return Err(read_only_err());
        }
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                let sql_owned = sql.to_owned();
                let params_owned = params.to_vec();
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().map_err(|_| {
                        StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                    })?;
                    sqlite_execute_conn(&guard, &sql_owned, &params_owned)
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro de tarefa SQLite: {e}")))?
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                let params_owned = params.to_vec();
                run_pg_async(pool, move |pool| async move {
                    let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params_owned
                        .iter()
                        .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                        .collect();
                    client
                        .execute(&pg_sql, &refs)
                        .await
                        .map_err(|e| pg_sql_err("execute", e))
                })
                .await
            }
        }
    }

    pub fn query_rows(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                sqlite_query_conn(&guard, sql, params)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                block_on_pg(async {
                    let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                        .iter()
                        .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                        .collect();
                    let pg_rows = client
                        .query(&pg_sql, &refs)
                        .await
                        .map_err(|e| pg_sql_err("query_rows", e))?;
                    pg_rows.iter().map(SqlRow::from_pg_row).collect()
                })?
            }
        }
    }

    pub async fn query_rows_async(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Vec<SqlRow>> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                let sql_owned = sql.to_owned();
                let params_owned = params.to_vec();
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().map_err(|_| {
                        StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                    })?;
                    sqlite_query_conn(&guard, &sql_owned, &params_owned)
                })
                .await
                .map_err(|e| StoreError::BadRequest(format!("Erro de tarefa SQLite: {e}")))?
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                let pg_sql = translate_sqlite_placeholders_to_pg(sql);
                let params_owned = params.to_vec();
                run_pg_async(pool, move |pool| async move {
                    let client = pool.get().await.map_err(|e| pg_err("pool_get", e))?;
                    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params_owned
                        .iter()
                        .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
                        .collect();
                    let pg_rows = client
                        .query(&pg_sql, &refs)
                        .await
                        .map_err(|e| pg_sql_err("query_rows", e))?;
                    pg_rows.iter().map(SqlRow::from_pg_row).collect()
                })
                .await
            }
        }
    }

    pub fn query_opt(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        let rows = self.query_rows(sql, params)?;
        single_opt_row(rows)
    }

    pub async fn query_opt_async(&self, sql: &str, params: &[SqlParam]) -> StoreResult<Option<SqlRow>> {
        let rows = self.query_rows_async(sql, params).await?;
        single_opt_row(rows)
    }

    pub fn in_transaction<T, F>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&SqlTx<'_>) -> StoreResult<T>,
    {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, read_only } => {
                let mut guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                let tx = guard.transaction()?;
                let sql_tx = SqlTx::Sqlite {
                    tx: &tx,
                    read_only: *read_only,
                };
                let res = f(&sql_tx)?;
                tx.commit()?;
                Ok(res)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, read_only } => {
                let client = block_on_pg(pool.get())?.map_err(|e| pg_err("pool_get", e))?;
                let begin_sql = if *read_only {
                    "BEGIN READ ONLY"
                } else {
                    "BEGIN"
                };
                block_on_pg(client.batch_execute(begin_sql))?
                    .map_err(|e| pg_err("tx_begin", e))?;

                struct PgRollbackGuard<'a>(&'a deadpool_postgres::Object, bool);
                impl Drop for PgRollbackGuard<'_> {
                    fn drop(&mut self) {
                        if !self.1 {
                            let _ = block_on_pg(self.0.batch_execute("ROLLBACK"));
                        }
                    }
                }

                let mut rollback_guard = PgRollbackGuard(&client, false);
                let sql_tx = SqlTx::Postgres {
                    client: &client,
                    read_only: *read_only,
                };
                let val = f(&sql_tx)?;
                block_on_pg(client.batch_execute("COMMIT"))?
                    .map_err(|e| pg_err("tx_commit", e))?;
                rollback_guard.1 = true;
                Ok(val)
            }
        }
    }

    /// Runs `PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);` only on writable SQLite;
    /// safe no-op on PostgreSQL or read-only replicas.
    pub fn checkpoint_wal(&self) -> StoreResult<()> {
        if self.is_postgres() || self.is_read_only() {
            return Ok(());
        }
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { conn, .. } => {
                let guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                guard.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);")?;
                Ok(())
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { .. } => Ok(()),
        }
    }

    /// Runs a closure over `&mut Connection` when in SQLite mode (returns error in PostgreSQL).
    #[cfg(feature = "sqlite")]
    pub fn with_sqlite_conn<T, F>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&mut Connection) -> StoreResult<T>,
    {
        match self {
            Self::Sqlite { conn, .. } => {
                let mut guard = conn.lock().map_err(|_| {
                    StoreError::BadRequest(String::from("Mutex da conexão SQLite corrompido."))
                })?;
                f(&mut guard)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { .. } => Err(StoreError::BadRequest(String::from(
                "Operação exclusiva de SQLite invocada em backend PostgreSQL.",
            ))),
        }
    }

    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn pg_pool(&self) -> Option<&Pool> {
        match self {
            Self::Postgres { pool, .. } => Some(pool),
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => None,
        }
    }

    #[cfg(feature = "postgres")]
    pub fn run_pg_blocking<'a, F, T>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(
            crate::postgres_adapter::PostgresCivicStore,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StoreResult<T>> + Send + 'a>>,
        T: Send,
    {
        match self {
            Self::Postgres { pool, read_only } => {
                let store = crate::postgres_adapter::PostgresCivicStore::from_pool(
                    pool.clone(),
                    *read_only,
                );
                block_on_pg(f(store))?
            }
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => Err(StoreError::BadRequest(String::from(
                "Operação exclusiva de PostgreSQL invocada em backend SQLite.",
            ))),
        }
    }

    /// Runs `f` only if an exclusive non-blocking session advisory lock is acquired on PostgreSQL
    /// (acquires and releases on the exact same pooled connection). In SQLite mode, executes `f`
    /// directly and returns `Ok(true)`. Returns `Ok(false)` when another replica holds the lock.
    pub async fn try_with_advisory_lock_async<F, Fut>(
        &self,
        lock_key: i64,
        f: F,
    ) -> StoreResult<bool>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = StoreResult<()>> + Send,
    {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => {
                #[cfg(not(feature = "postgres"))]
                let _ = lock_key;
                f().await?;
                Ok(true)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres { pool, .. } => {
                let client = pool.get().await.map_err(|e| pg_err("advisory_pool_get", e))?;
                let row = client
                    .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
                    .await
                    .map_err(|e| pg_sql_err("try_advisory_lock", e))?;
                let acquired: bool = row.try_get(0).map_err(|e| pg_err("try_advisory_col", e))?;
                if !acquired {
                    return Ok(false);
                }
                let run_res = f().await;
                let _ = client
                    .execute("SELECT pg_advisory_unlock($1)", &[&lock_key])
                    .await;
                run_res?;
                Ok(true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_translator_handles_multi_digits_and_literals() {
        assert_eq!(
            translate_sqlite_placeholders_to_pg(
                "SELECT * FROM t WHERE a = ?1 AND b = ?2 AND c = ?10 AND d = ?11"
            ),
            "SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $10 AND d = $11"
        );
        assert_eq!(
            translate_sqlite_placeholders_to_pg(
                "SELECT '?1 and ?10' AS literal, 'it''s ?2 fine' AS esc FROM t WHERE id = ?1 AND k = ?11"
            ),
            "SELECT '?1 and ?10' AS literal, 'it''s ?2 fine' AS esc FROM t WHERE id = $1 AND k = $11"
        );
        assert_eq!(
            translate_sqlite_placeholders_to_pg(
                "SELECT \"col?1\" FROM t -- ?2 comment\n/* ?3 block */ WHERE x = ?10"
            ),
            "SELECT \"col?1\" FROM t -- ?2 comment\n/* ?3 block */ WHERE x = $10"
        );
        assert_eq!(
            translate_sqlite_placeholders_to_pg(
                "SELECT $$raw ?1 ?10$$, $tag$also ?2$tag$ FROM t WHERE a = ?1 AND b = ?2"
            ),
            "SELECT $$raw ?1 ?10$$, $tag$also ?2$tag$ FROM t WHERE a = $1 AND b = $2"
        );
        assert_eq!(
            translate_sqlite_placeholders_to_pg("SELECT * FROM t WHERE a = ? AND b = ?"),
            "SELECT * FROM t WHERE a = $1 AND b = $2"
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_crud_and_transactions_work_end_to_end() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("open mem");
        assert!(!db.is_postgres());
        db.init_schema().expect("init schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, centroid_lat, centroid_lon, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                &[
                    SqlParam::from("br-pe-recife"),
                    SqlParam::Null,
                    SqlParam::from("municipality"),
                    SqlParam::from("Recife"),
                    SqlParam::Float(-8.0476),
                    SqlParam::Float(-34.8770),
                    SqlParam::from("2026-01-01T00:00:00Z"),
                ],
            )?;
            Ok(())
        })
        .expect("insert tx");

        let err = db.in_transaction(|tx| -> StoreResult<()> {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlParam::from("br-pe-olinda"),
                    SqlParam::Null,
                    SqlParam::from("municipality"),
                    SqlParam::from("Olinda"),
                    SqlParam::from("2026-01-01T00:00:00Z"),
                ],
            )?;
            Err(StoreError::BadRequest(String::from("abort tx")))
        });
        assert!(err.is_err());

        let row = db
            .query_opt(
                "SELECT id, parent_id, name, centroid_lat FROM territories WHERE id = ?1",
                &[SqlParam::from("br-pe-recife")],
            )
            .expect("query_opt")
            .expect("row present");
        assert_eq!(row.get_string(0).expect("id"), "br-pe-recife");
        assert_eq!(row.get_opt_string(1).expect("parent"), None);
        assert_eq!(row.get_string(2).expect("name"), "Recife");
        assert!((row.get_f64(3).expect("lat") - (-8.0476)).abs() < 1e-6);

        let rolled_back = db
            .query_opt(
                "SELECT id FROM territories WHERE id = ?1",
                &[SqlParam::from("br-pe-olinda")],
            )
            .expect("query olinda");
        assert!(rolled_back.is_none());

        db.checkpoint_wal().expect("checkpoint wal");
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_sql_db_getters_placeholders_and_transactions_work() {
        let _pg_guard = crate::pg_test_lock().lock().await;
        let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
        let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
            Ok(v) if !v.trim().is_empty() => v,
            _ if require_pg => {
                panic!("CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL definida");
            }
            _ => return,
        };

        let db = CivicSqlDb::connect_postgres(&pg_url).expect("connect pg");
        assert!(db.is_postgres());
        db.init_schema_async().await.expect("init pg schema");

        // Validate portable getters INT4/INT8, FLOAT4/FLOAT8, BOOL/INT, TEXT, NULL
        let row = db
            .query_opt_async(
                "SELECT ?1::INT4 AS i4, 9876543210::INT8 AS i8,
                        1.5::FLOAT4 AS f4, 2.25::FLOAT8 AS f8,
                        ?2::BOOL AS b_true, 0::INT4 AS b_int_false,
                        ?3::TEXT AS txt, ?4::TEXT AS nul,
                        '?1 literal ?10' AS lit",
                &[
                    SqlParam::Int(42),
                    SqlParam::Bool(true),
                    SqlParam::from("olá-capiba"),
                    SqlParam::Null,
                ],
            )
            .await
            .expect("pg types query")
            .expect("row");

        assert_eq!(row.get_i64(0).expect("INT4 as i64"), 42);
        assert_eq!(row.get_i32(0).expect("INT4 as i32"), 42);
        assert_eq!(row.get_i64(1).expect("INT8 as i64"), 9_876_543_210);
        assert!((row.get_f64(2).expect("FLOAT4 as f64") - 1.5).abs() < 1e-6);
        assert!((row.get_f64(3).expect("FLOAT8 as f64") - 2.25).abs() < 1e-9);
        assert!(row.get_bool(4).expect("BOOL true"));
        assert!(!row.get_bool(5).expect("INT4 0 as bool"));
        assert_eq!(row.get_string(6).expect("TEXT as String"), "olá-capiba");
        assert_eq!(row.get_opt_string(7).expect("NULL opt string"), None);
        assert_eq!(row.get_opt_i64(7).expect("NULL opt i64"), None);
        assert_eq!(row.get_string(8).expect("literal"), "?1 literal ?10");

        // Validate sync execution + in_transaction + rollback inside tokio::test (CurrentThread)
        let res = db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET name = EXCLUDED.name",
                &[
                    SqlParam::from("pg-sql-db-tx-test"),
                    SqlParam::Null,
                    SqlParam::from("custom_zone"),
                    SqlParam::from("Zona TX Commit"),
                    SqlParam::from("2026-01-01T00:00:00Z"),
                ],
            )?;
            let r = tx
                .query_opt(
                    "SELECT name FROM territories WHERE id = ?1",
                    &[SqlParam::from("pg-sql-db-tx-test")],
                )?
                .expect("inserted in tx");
            assert_eq!(r.get_string(0)?, "Zona TX Commit");
            Ok(123_i64)
        });
        assert_eq!(res.expect("tx commit"), 123);

        let rb = db.in_transaction(|tx| -> StoreResult<()> {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlParam::from("pg-sql-db-tx-rollback"),
                    SqlParam::Null,
                    SqlParam::from("custom_zone"),
                    SqlParam::from("Zona Rollback"),
                    SqlParam::from("2026-01-01T00:00:00Z"),
                ],
            )?;
            Err(StoreError::BadRequest(String::from("force rollback")))
        });
        assert!(rb.is_err());

        let missing = db
            .query_opt_async(
                "SELECT id FROM territories WHERE id = ?1",
                &[SqlParam::from("pg-sql-db-tx-rollback")],
            )
            .await
            .expect("query rollback");
        assert!(missing.is_none());

        db.execute_async(
            "DELETE FROM territories WHERE id = ?1",
            &[SqlParam::from("pg-sql-db-tx-test")],
        )
        .await
        .expect("cleanup");

        // WAL checkpoint on Postgres is a safe no-op
        db.checkpoint_wal().expect("pg checkpoint_wal noop");
    }
}
