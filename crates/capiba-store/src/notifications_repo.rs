//! Permanent Algedonic Notifications Repository (append-only).
//!
//! Notifications are automatically generated from real updates to official data
//! and critical audit events (provenance, verified omissions, PNCP financial divergence,
//! QSA alerts, System 3* queue, equivocation certificates, and algedonic signal milestones),
//! and are protected against UPDATE/DELETE by SQLite triggers.

use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(feature = "sqlite")]
use crate::capital_repo::{
    evaluate_qsa_risk_alerts, get_silent_high_value_audit_queue_scoped,
    list_contracts_with_audit_scoped, list_equivocation_certificates,
};
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use crate::routing_repo::{TERRITORY_SUBTREE_SQL, get_territory_ancestry};
use crate::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use crate::sql_db::SqliteConnRef;

pub const VALID_POLARITIES: &[&str] = &["pain", "pleasure", "info"];
pub const VALID_CATEGORIES: &[&str] = &[
    "data_update",
    "omission",
    "capital_divergence",
    "qsa_alert",
    "s3star_silence",
    "equivocation",
    "signal_lifecycle",
];

#[derive(Debug, Clone)]
pub struct NewAlgedonicNotification<'a> {
    pub dedup_seed: &'a str,
    pub territory_id: Option<&'a str>,
    pub category: &'a str,
    pub polarity: &'a str,
    pub severity: i64,
    pub title: &'a str,
    pub summary: &'a str,
    pub source_code: Option<&'a str>,
    pub entity_type: Option<&'a str>,
    pub entity_id: Option<&'a str>,
    pub payload_sha256: Option<&'a str>,
    pub metadata_json: &'a str,
    pub created_at: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgedonicNotificationOut {
    pub id: i64,
    pub territory_id: Option<String>,
    pub territory_name: Option<String>,
    pub category: String,
    pub polarity: String,
    pub severity: i64,
    pub title: String,
    pub summary: String,
    pub source_code: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub payload_sha256: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgedonicNotificationsFeedOut {
    pub permanent: bool,
    pub total_count: i64,
    pub pain_count: i64,
    pub pleasure_count: i64,
    pub info_count: i64,
    pub latest_id: i64,
    pub items: Vec<AlgedonicNotificationOut>,
}

#[derive(Debug, Clone, Default)]
pub struct NotificationQuery<'a> {
    pub territory_id: Option<&'a str>,
    pub polarity: Option<&'a str>,
    pub category: Option<&'a str>,
    pub before_id: Option<i64>,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct PreviousProvenanceSnapshot {
    pub status: String,
    pub records_count: i64,
    pub reference_year: Option<i64>,
    pub payload_sha256: Option<String>,
}

pub fn record_algedonic_notification_db(
    db: &impl SqlExec,
    input: &NewAlgedonicNotification<'_>,
) -> StoreResult<bool> {
    if !VALID_CATEGORIES.contains(&input.category) {
        return Err(StoreError::BadRequest(format!(
            "Categoria de notificação inválida: {}",
            input.category
        )));
    }
    if !VALID_POLARITIES.contains(&input.polarity) {
        return Err(StoreError::BadRequest(format!(
            "Polaridade de notificação inválida: {}",
            input.polarity
        )));
    }

    let dedup_key = sha256_hex(input.dedup_seed.as_bytes());
    let severity = input.severity.clamp(1, 5);
    let rows = db.execute(
        "INSERT INTO algedonic_notifications (
            dedup_key, territory_id, category, polarity, severity,
            title, summary, source_code, entity_type, entity_id,
            payload_sha256, metadata_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT (dedup_key) DO NOTHING",
        &[
            SqlParam::from(dedup_key),
            SqlParam::from(input.territory_id),
            SqlParam::from(input.category),
            SqlParam::from(input.polarity),
            SqlParam::from(severity),
            SqlParam::from(input.title),
            SqlParam::from(input.summary),
            SqlParam::from(input.source_code),
            SqlParam::from(input.entity_type),
            SqlParam::from(input.entity_id),
            SqlParam::from(input.payload_sha256),
            SqlParam::from(input.metadata_json),
            SqlParam::from(input.created_at),
        ],
    )?;
    Ok(rows > 0)
}

#[cfg(feature = "sqlite")]
pub fn record_algedonic_notification(
    conn: &Connection,
    input: &NewAlgedonicNotification<'_>,
) -> StoreResult<bool> {
    record_algedonic_notification_db(&SqliteConnRef(conn), input)
}

#[allow(clippy::too_many_arguments)]
pub fn record_provenance_update_notification_db(
    db: &impl SqlExec,
    prev: Option<&PreviousProvenanceSnapshot>,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<bool> {
    let changed = match prev {
        None => true,
        Some(p) => {
            p.status != status
                || p.records_count != records_count.max(0)
                || p.reference_year != reference_year
                || p.payload_sha256.as_deref() != payload_sha256
        }
    };
    if !changed {
        return Ok(false);
    }

    let year_txt = reference_year
        .map(|y| y.to_string())
        .unwrap_or_else(|| String::from("s/ano"));
    let hash_part = payload_sha256.unwrap_or("none");
    let count_norm = records_count.max(0);
    let dedup_seed = format!(
        "prov|{territory_id}|{source_code}|{status}|{year_txt}|{count_norm}|{hash_part}"
    );
    let meta = json!({
        "axis_code": axis_code,
        "status": status,
        "reference_year": reference_year,
        "records_count": count_norm,
    })
    .to_string();

    let prev_omitted = prev.is_some_and(|p| p.status == "entity_omission_verified");

    let (category, polarity, severity, title, summary) = if status == "entity_omission_verified" {
        (
            "omission",
            "pain",
            4,
            format!("Omissão oficial verificada · {source_label}"),
            format!(
                "Eixo {axis_code} ({source_label}, ref. {year_txt}): {detail}"
            ),
        )
    } else if prev_omitted && status == "ingested" {
        (
            "data_update",
            "pleasure",
            3,
            format!("Omissão regularizada · {source_label}"),
            format!(
                "Eixo {axis_code} ({source_label}, ref. {year_txt}) passou a registrar {count_norm} registro(s)."
            ),
        )
    } else if status == "ingested" {
        (
            "data_update",
            "info",
            2,
            format!("Dados oficiais atualizados · {source_label}"),
            format!(
                "Eixo {axis_code} ({source_label}, ref. {year_txt}): {count_norm} registro(s) auditados."
            ),
        )
    } else if prev.is_some_and(|p| p.status == "ingested") && status == "source_unavailable" {
        (
            "data_update",
            "pain",
            2,
            format!("Fonte oficial indisponível · {source_label}"),
            format!("Eixo {axis_code} ({source_label}): {detail}"),
        )
    } else {
        return Ok(false);
    };

    record_algedonic_notification_db(
        db,
        &NewAlgedonicNotification {
            dedup_seed: &dedup_seed,
            territory_id: Some(territory_id),
            category,
            polarity,
            severity,
            title: &title,
            summary: &summary,
            source_code: Some(source_code),
            entity_type: Some("provenance"),
            entity_id: Some(source_code),
            payload_sha256,
            metadata_json: &meta,
            created_at: checked_at,
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn record_provenance_update_notification(
    conn: &Connection,
    prev: Option<&PreviousProvenanceSnapshot>,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<bool> {
    record_provenance_update_notification_db(
        &SqliteConnRef(conn),
        prev,
        territory_id,
        axis_code,
        source_code,
        source_label,
        status,
        reference_year,
        records_count,
        payload_sha256,
        detail,
        checked_at,
    )
}

/// Dual-SQL version of [`sync_notifications_from_data`] operating on SQLite or PostgreSQL.
pub fn sync_notifications_from_data_db(
    db: &CivicSqlDb,
    territory_id: Option<&str>,
) -> StoreResult<usize> {
    if db.is_postgres() {
        #[cfg(feature = "postgres")]
        {
            use crate::ports::TerritoryStorePort;
            let tid_owned = territory_id.map(str::to_owned);
            return db.run_pg_blocking(|store| {
                Box::pin(async move {
                    store.sync_notifications_for_territory(tid_owned.as_deref()).await
                })
            });
        }
        #[cfg(not(feature = "postgres"))]
        {
            return Err(StoreError::BadRequest(String::from(
                "Backend PostgreSQL requer --features postgres.",
            )));
        }
    }
    #[cfg(feature = "sqlite")]
    {
        db.with_sqlite_conn(|conn| sync_notifications_from_data(conn, territory_id))
    }
    #[cfg(not(feature = "sqlite"))]
    {
        let _ = territory_id;
        Err(StoreError::BadRequest(String::from(
            "Backend SQLite requer --features sqlite.",
        )))
    }
}

/// Reconciles permanent algedonic notifications from the real data currently stored
/// in SQLite (provenance, PNCP divergence, QSA, 3* queue, equivocations, and signals).
/// Fully idempotent by `dedup_key`.
#[cfg(feature = "sqlite")]
pub fn sync_notifications_from_data(
    conn: &Connection,
    territory_id: Option<&str>,
) -> StoreResult<usize> {
    let mut created = 0usize;
    let now = utc_now_iso();

    let scope_tid: Option<&str> = territory_id.map(str::trim).filter(|s| !s.is_empty());

    // 1. Official provenance (verified omissions and real ingestions)
    struct ProvRow {
        territory_id: String,
        axis_code: String,
        source_code: String,
        source_label: String,
        status: String,
        reference_year: Option<i64>,
        records_count: i64,
        payload_sha256: Option<String>,
        detail: String,
        checked_at: String,
    }
    let prov_rows: Vec<ProvRow> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, payload_sha256, detail, checked_at
             FROM territory_data_provenance
             WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
               AND status IN ('entity_omission_verified', 'ingested')
             ORDER BY checked_at DESC
             LIMIT 250"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map([tid], |r| {
            Ok(ProvRow {
                territory_id: r.get(0)?,
                axis_code: r.get(1)?,
                source_code: r.get(2)?,
                source_label: r.get(3)?,
                status: r.get(4)?,
                reference_year: r.get(5)?,
                records_count: r.get(6)?,
                payload_sha256: r.get(7)?,
                detail: r.get(8)?,
                checked_at: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    } else {
        let mut stmt = conn.prepare(
            "SELECT territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, payload_sha256, detail, checked_at
             FROM territory_data_provenance
             WHERE status IN ('entity_omission_verified', 'ingested')
             ORDER BY checked_at DESC
             LIMIT 250",
        )?;
        stmt.query_map([], |r| {
            Ok(ProvRow {
                territory_id: r.get(0)?,
                axis_code: r.get(1)?,
                source_code: r.get(2)?,
                source_label: r.get(3)?,
                status: r.get(4)?,
                reference_year: r.get(5)?,
                records_count: r.get(6)?,
                payload_sha256: r.get(7)?,
                detail: r.get(8)?,
                checked_at: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    for row in prov_rows {
        if record_provenance_update_notification(
            conn,
            None,
            &row.territory_id,
            &row.axis_code,
            &row.source_code,
            &row.source_label,
            &row.status,
            row.reference_year,
            row.records_count,
            row.payload_sha256.as_deref(),
            &row.detail,
            &row.checked_at,
        )? {
            created += 1;
        }
    }

    // 2. Financial vs Field Divergence across PNCP contracts, QSA, and S3* queue (including descendants)
    let tid_arg = territory_id.map(str::trim).filter(|s| !s.is_empty());
    let contract_scope_tids: Vec<Option<String>> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT DISTINCT territory_id FROM public_contracts WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map([tid], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(Some)
            .collect()
    } else {
        vec![None]
    };

    for ct_tid in &contract_scope_tids {
        let ct_arg = ct_tid.as_deref();
        if let Ok(div_contracts) =
            list_contracts_with_audit_scoped(conn, None, None, None, ct_arg, true)
        {
            for c in div_contracts.into_iter().take(60) {
                let dedup_seed = format!(
                    "capdiv|{}|{}|{}|{}",
                    c.id, c.paid_value_cents, c.field_audit_irregularities, c.corroborated_signals
                );
                let title = format!("Divergência pago × campo · {}", c.contract_number);
                let summary = format!(
                    "{} ({:.1}% pago · R$ {:.2}): {}",
                    c.contractor_name,
                    c.paid_pct,
                    c.total_value_brl,
                    c.divergence_reasons.join("; ")
                );
                if record_algedonic_notification(
                    conn,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: Some(&c.territory_id),
                        category: "capital_divergence",
                        polarity: "pain",
                        severity: 5,
                        title: &title,
                        summary: &summary,
                        source_code: Some("pncp_contracts"),
                        entity_type: Some("contract"),
                        entity_id: Some(&c.id),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )? {
                    created += 1;
                }
            }
        }

        // 3. Corporate alerts QSA x TSE
        if let Ok(qsa_alerts) = evaluate_qsa_risk_alerts(conn, ct_arg) {
            for alert in qsa_alerts.into_iter().take(40) {
                let dedup_seed = format!(
                    "qsa|{}|{}|{}|{}",
                    ct_arg.unwrap_or("br"),
                    alert.alert_kind,
                    alert.partner_doc_hash,
                    alert.contractor_ids.join(",")
                );
                let title = format!("Alerta societário QSA · {}", alert.partner_name);
                let sev = if alert.severity.eq_ignore_ascii_case("high") {
                    4
                } else {
                    3
                };
                if record_algedonic_notification(
                    conn,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: ct_arg.or(tid_arg),
                        category: "qsa_alert",
                        polarity: "pain",
                        severity: sev,
                        title: &title,
                        summary: &alert.detail,
                        source_code: Some("rfb_qsa"),
                        entity_type: Some("contractor"),
                        entity_id: alert.contractor_ids.first().map(String::as_str),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )? {
                    created += 1;
                }
            }
        }

        // 4. Proactive System 3* queue (high-value contracts under community silence)
        if let Ok(silent) = get_silent_high_value_audit_queue_scoped(conn, None, ct_arg, 25) {
            for c in silent {
                let dedup_seed = format!("s3silent|{}|{}", c.id, c.total_value_cents);
                let title = format!("Silêncio de alto valor (S3*) · {}", c.contract_number);
                let summary = format!(
                    "{} — R$ {:.2} sem relatos nem vistorias em campo.",
                    c.contractor_name, c.total_value_brl
                );
                if record_algedonic_notification(
                    conn,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: Some(&c.territory_id),
                        category: "s3star_silence",
                        polarity: "pain",
                        severity: 3,
                        title: &title,
                        summary: &summary,
                        source_code: Some("s3star_queue"),
                        entity_type: Some("contract"),
                        entity_id: Some(&c.id),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )? {
                    created += 1;
                }
            }
        }
    }

    // 5. Cryptographic equivocation certificates
    if let Ok(certs) = list_equivocation_certificates(conn, None, None, None) {
        for cert in certs
            .into_iter()
            .filter(|c| {
                scope_tid.is_none_or(|tid| {
                    c.territory_id == tid
                        || get_territory_ancestry(conn, &c.territory_id)
                            .is_ok_and(|anc| anc.iter().any(|id| id == tid))
                })
            })
            .take(40)
        {
            let dedup_seed = format!("equiv|{}|{}", cert.id, cert.payload_sha256);
            let title = format!("Certificado de equivocação · {}:{}", cert.entity_type, cert.entity_id);
            let summary = format!("Contradição verificada: {} vs {}.", cert.claim_a_ref, cert.claim_b_ref);
            if record_algedonic_notification(
                conn,
                &NewAlgedonicNotification {
                    dedup_seed: &dedup_seed,
                    territory_id: Some(&cert.territory_id),
                    category: "equivocation",
                    polarity: "pain",
                    severity: 5,
                    title: &title,
                    summary: &summary,
                    source_code: Some("equivocation_crdt"),
                    entity_type: Some(&cert.entity_type),
                    entity_id: Some(&cert.entity_id),
                    payload_sha256: Some(&cert.payload_sha256),
                    metadata_json: "{}",
                    created_at: &cert.created_at,
                },
            )? {
                created += 1;
            }
        }
    }

    // 6. Algedonic signal milestones (`alert_ready`, `escalated`, `resolved_confirmed`)
    struct SigMilestone {
        id: String,
        protocol_code: String,
        territory_id: String,
        trust_tier: String,
        severity: i64,
        summary: String,
        updated_at: String,
    }
    let sig_rows: Vec<SigMilestone> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT id, protocol_code, territory_id, trust_tier, severity, summary, updated_at
             FROM algedonic_signals
             WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
               AND trust_tier IN ('alert_ready', 'escalated', 'resolved_confirmed')
             ORDER BY updated_at DESC
             LIMIT 80"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map([tid], |r| {
            Ok(SigMilestone {
                id: r.get(0)?,
                protocol_code: r.get(1)?,
                territory_id: r.get(2)?,
                trust_tier: r.get(3)?,
                severity: r.get(4)?,
                summary: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, protocol_code, territory_id, trust_tier, severity, summary, updated_at
             FROM algedonic_signals
             WHERE trust_tier IN ('alert_ready', 'escalated', 'resolved_confirmed')
             ORDER BY updated_at DESC
             LIMIT 80",
        )?;
        stmt.query_map([], |r| {
            Ok(SigMilestone {
                id: r.get(0)?,
                protocol_code: r.get(1)?,
                territory_id: r.get(2)?,
                trust_tier: r.get(3)?,
                severity: r.get(4)?,
                summary: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    for s in sig_rows {
        let (polarity, sev, label) = match s.trust_tier.as_str() {
            "resolved_confirmed" => ("pleasure", 3, "Resolução comunitária confirmada"),
            "escalated" => ("pain", s.severity.max(4), "Sinal escalonado por contestação/SLA"),
            _ => ("pain", s.severity.max(3), "Alerta comunitário atingiu quórum"),
        };
        let dedup_seed = format!("sig|{}|{}", s.id, s.trust_tier);
        let title = format!("{label} · {}", s.protocol_code);
        if record_algedonic_notification(
            conn,
            &NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&s.territory_id),
                category: "signal_lifecycle",
                polarity,
                severity: sev,
                title: &title,
                summary: &s.summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(&s.id),
                payload_sha256: None,
                metadata_json: "{}",
                created_at: &s.updated_at,
            },
        )? {
            created += 1;
        }
    }

    Ok(created)
}

#[cfg(feature = "sqlite")]
pub fn list_algedonic_notifications(
    conn: &Connection,
    q: &NotificationQuery<'_>,
) -> StoreResult<AlgedonicNotificationsFeedOut> {
    if let Some(pol) = q.polarity.map(str::trim).filter(|s| !s.is_empty())
        && !VALID_POLARITIES.contains(&pol)
    {
        return Err(StoreError::BadRequest(format!(
            "Filtro polarity inválido '{pol}'. Use: pain, pleasure ou info."
        )));
    }
    if let Some(cat) = q.category.map(str::trim).filter(|s| !s.is_empty())
        && !VALID_CATEGORIES.contains(&cat)
    {
        return Err(StoreError::BadRequest(format!(
            "Filtro category inválido '{cat}'."
        )));
    }

    let mut base_clauses: Vec<String> = Vec::new();
    let mut base_bind: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(tid) = q.territory_id.map(str::trim).filter(|s| !s.is_empty()) {
        base_clauses.push(format!(
            "(n.territory_id = ? OR n.territory_id IN ({TERRITORY_SUBTREE_SQL}))"
        ));
        base_bind.push(rusqlite::types::Value::Text(tid.to_owned()));
        base_bind.push(rusqlite::types::Value::Text(tid.to_owned()));
    }
    if let Some(cat) = q.category.map(str::trim).filter(|s| !s.is_empty()) {
        base_clauses.push(String::from("n.category = ?"));
        base_bind.push(rusqlite::types::Value::Text(cat.to_owned()));
    }

    let base_where = if base_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", base_clauses.join(" AND "))
    };

    let stats_sql = format!(
        "SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN n.polarity = 'pain' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN n.polarity = 'pleasure' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN n.polarity = 'info' THEN 1 ELSE 0 END), 0),
            COALESCE(MAX(n.id), 0)
         FROM algedonic_notifications n{base_where}"
    );
    let (total_count, pain_count, pleasure_count, info_count, latest_id): (
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = conn
        .query_row(&stats_sql, params_from_iter(base_bind.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?
        .unwrap_or((0, 0, 0, 0, 0));

    let mut list_clauses = base_clauses;
    let mut list_bind = base_bind;
    if let Some(pol) = q.polarity.map(str::trim).filter(|s| !s.is_empty()) {
        list_clauses.push(String::from("n.polarity = ?"));
        list_bind.push(rusqlite::types::Value::Text(pol.to_owned()));
    }
    if let Some(bid) = q.before_id.filter(|&v| v > 0) {
        list_clauses.push(String::from("n.id < ?"));
        list_bind.push(rusqlite::types::Value::Integer(bid));
    }

    let list_where = if list_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", list_clauses.join(" AND "))
    };
    let limit = q.limit.clamp(1, 200) as i64;
    list_bind.push(rusqlite::types::Value::Integer(limit));

    let items_sql = format!(
        "SELECT
            n.id, n.territory_id, t.name, n.category, n.polarity, n.severity,
            n.title, n.summary, n.source_code, n.entity_type, n.entity_id,
            n.payload_sha256, n.created_at
         FROM algedonic_notifications n
         LEFT JOIN territories t ON t.id = n.territory_id
         {list_where}
         ORDER BY n.id DESC
         LIMIT ?"
    );

    let mut stmt = conn.prepare(&items_sql)?;
    let items = stmt
        .query_map(params_from_iter(list_bind.iter()), |r| {
            Ok(AlgedonicNotificationOut {
                id: r.get(0)?,
                territory_id: r.get(1)?,
                territory_name: r.get(2)?,
                category: r.get(3)?,
                polarity: r.get(4)?,
                severity: r.get(5)?,
                title: r.get(6)?,
                summary: r.get(7)?,
                source_code: r.get(8)?,
                entity_type: r.get(9)?,
                entity_id: r.get(10)?,
                payload_sha256: r.get(11)?,
                created_at: r.get(12)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(AlgedonicNotificationsFeedOut {
        permanent: true,
        total_count,
        pain_count,
        pleasure_count,
        info_count,
        latest_id,
        items,
    })
}
