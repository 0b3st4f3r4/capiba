//! Database persistence helpers for SICONFI LOA, RREO, RGF, DCA-AB, and delivery audit indicators.

use capiba_store::error::StoreResult;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};

use crate::common::neighborhood_match::find_managing_authority_for_domain_db;
use crate::common::{checked_cents_to_x10000, checked_scale_metric_x10000};

use super::dca::{SiconfiDcaAbMetrics, SiconfiLoaRow};
use super::extrato::SiconfiExtratoSummary;
use super::rreo_rgf_parse::{
    SiconfiRgf05Metrics, SiconfiRgfMetrics, SiconfiRreo01Summary, SiconfiRreo02SubfuncMetrics,
    SiconfiRreo07Summary, SiconfiRreoLoaRow,
};

const INDICATOR_WITH_META_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

pub(super) fn select_siconfi_municipality_targets(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    all_municipalities: bool,
) -> StoreResult<Vec<(String, String)>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));
    let targets: Vec<(String, String)> = match (all_municipalities, uf_parent) {
        (true, Some(ref pid)) => db.query_rows(
            "SELECT m.id, m.ibge_code
             FROM territories m
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             ORDER BY CASE WHEN m.id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, m.id ASC",
            &[SqlParam::from(pid)],
        )?,
        (true, None) => db.query_rows(
            "SELECT m.id, m.ibge_code
             FROM territories m
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
             ORDER BY CASE WHEN m.id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, m.id ASC",
            &[],
        )?,
        (false, Some(ref pid)) => db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             ORDER BY m.id ASC",
            &[SqlParam::from(pid)],
        )?,
        (false, None) => db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
             ORDER BY m.id ASC",
            &[],
        )?,
    }
    .into_iter()
    .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
    .collect::<StoreResult<Vec<_>>>()?;

    Ok(match limit {
        Some(n) if n > 0 => targets.into_iter().take(n).collect(),
        _ => targets,
    })
}

pub fn persist_siconfi_loa_rows_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[SiconfiLoaRow],
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let upsert_loa_sql = "INSERT INTO budget_execution_loa (
            territory_id, authority_unit_id, policy_domain_code, fiscal_year,
            loa_function_code, authorized_cents, committed_cents, liquidated_cents,
            paid_cents, source_name, source_url, reference_period, is_provisional,
            budget_basis, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                   'Tesouro Nacional — SICONFI (DCA-Anexo I-E Oficial)', ?10, ?11, 0,
                   'dca_committed', ?12)
         ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
            authority_unit_id = EXCLUDED.authority_unit_id,
            loa_function_code = EXCLUDED.loa_function_code,
            authorized_cents = EXCLUDED.authorized_cents,
            committed_cents = EXCLUDED.committed_cents,
            liquidated_cents = EXCLUDED.liquidated_cents,
            paid_cents = EXCLUDED.paid_cents,
            reference_period = EXCLUDED.reference_period,
            is_provisional = 0,
            budget_basis = 'dca_committed',
            updated_at = EXCLUDED.updated_at";
    let mut cnt = 0_usize;
    for l in items {
        let dca_ref_period = l.fiscal_year.to_string();
        // If an RREO row (`budget_basis='loa_authorized'`) already exists for this domain/year,
        // only enrich `paid_cents` without duplicating a row in `SUM(authorized_cents)`.
        let has_loa_auth = tx
            .query_opt(
                "SELECT EXISTS(
                    SELECT 1 FROM budget_execution_loa
                    WHERE territory_id = ?1 AND policy_domain_code = ?2
                      AND fiscal_year = ?3 AND budget_basis = 'loa_authorized'
                )",
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from(l.policy_domain_code),
                    SqlParam::Int(l.fiscal_year),
                ],
            )?
            .and_then(|r| r.get_bool(0).ok())
            .unwrap_or(false);
        if has_loa_auth {
            tx.execute(
                "UPDATE budget_execution_loa
                 SET paid_cents = CASE WHEN paid_cents <= 0 AND ?1 > 0 THEN ?1 ELSE paid_cents END,
                     updated_at = ?2
                 WHERE territory_id = ?3 AND policy_domain_code = ?4
                   AND fiscal_year = ?5 AND budget_basis = 'loa_authorized'",
                &[
                    SqlParam::Int(l.paid_cents),
                    SqlParam::from(now),
                    SqlParam::from(mun_tid),
                    SqlParam::from(l.policy_domain_code),
                    SqlParam::Int(l.fiscal_year),
                ],
            )?;
            cnt += 1;
            continue;
        }
        let auth_id = find_managing_authority_for_domain_db(tx, mun_tid, l.policy_domain_code);
        tx.execute(
            upsert_loa_sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(auth_id),
                SqlParam::from(l.policy_domain_code),
                SqlParam::Int(l.fiscal_year),
                SqlParam::from(l.loa_function_code),
                SqlParam::Int(l.authorized_cents),
                SqlParam::Int(l.committed_cents),
                SqlParam::Int(l.liquidated_cents),
                SqlParam::Int(l.paid_cents),
                SqlParam::from(source_url),
                SqlParam::from(&dca_ref_period),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

fn is_rreo_period_provisional(reference_period: &str, fallback_flag: bool) -> bool {
    let up = reference_period.trim().to_ascii_uppercase();
    if up.ends_with("-B1")
        || up.ends_with("-B2")
        || up.ends_with("-B3")
        || up.ends_with("-B4")
        || up.ends_with("-B5")
    {
        return true;
    }
    if up.ends_with("-B6") {
        return false;
    }
    fallback_flag
}

pub fn persist_siconfi_rreo_rows_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[SiconfiRreoLoaRow],
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let upsert_sql = "INSERT INTO budget_execution_loa (
            territory_id, authority_unit_id, policy_domain_code, fiscal_year,
            loa_function_code, authorized_cents, committed_cents, liquidated_cents,
            paid_cents, source_name, source_url, reference_period, is_provisional,
            budget_basis, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                   'Tesouro Nacional — SICONFI (RREO Anexo 02 Oficial)', ?10, ?11, ?12,
                   'loa_authorized', ?13)
         ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
            authority_unit_id = EXCLUDED.authority_unit_id,
            loa_function_code = EXCLUDED.loa_function_code,
            authorized_cents = EXCLUDED.authorized_cents,
            committed_cents = EXCLUDED.committed_cents,
            liquidated_cents = EXCLUDED.liquidated_cents,
            paid_cents = CASE WHEN EXCLUDED.paid_cents > 0 THEN EXCLUDED.paid_cents ELSE budget_execution_loa.paid_cents END,
            source_url = EXCLUDED.source_url,
            reference_period = EXCLUDED.reference_period,
            is_provisional = EXCLUDED.is_provisional,
            budget_basis = 'loa_authorized',
            updated_at = EXCLUDED.updated_at";

    let mut cnt = 0_usize;
    for r in items {
        // Preserve `paid_cents` from any prior DCA row and delete the `dca_committed` row
        // to prevent double counting in `SUM(authorized_cents)` queries.
        let dca_paid: i64 = tx
            .query_opt(
                "SELECT COALESCE(MAX(paid_cents), 0) FROM budget_execution_loa
                 WHERE territory_id = ?1 AND policy_domain_code = ?2
                   AND fiscal_year = ?3 AND budget_basis = 'dca_committed'",
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from(r.policy_domain_code),
                    SqlParam::Int(r.fiscal_year),
                ],
            )?
            .and_then(|row| row.get_i64(0).ok())
            .unwrap_or(0);

        tx.execute(
            "DELETE FROM budget_execution_loa
             WHERE territory_id = ?1 AND policy_domain_code = ?2
               AND fiscal_year = ?3 AND budget_basis = 'dca_committed'",
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(r.policy_domain_code),
                SqlParam::Int(r.fiscal_year),
            ],
        )?;

        let auth_id = find_managing_authority_for_domain_db(tx, mun_tid, r.policy_domain_code);
        let is_prov = is_rreo_period_provisional(&r.reference_period, r.is_provisional);
        tx.execute(
            upsert_sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(auth_id),
                SqlParam::from(r.policy_domain_code),
                SqlParam::Int(r.fiscal_year),
                SqlParam::from(r.loa_function_code),
                SqlParam::Int(r.authorized_cents),
                SqlParam::Int(r.committed_cents),
                SqlParam::Int(r.liquidated_cents),
                SqlParam::Int(dca_paid.max(0)),
                SqlParam::from(source_url),
                SqlParam::from(&r.reference_period),
                SqlParam::Int(if is_prov { 1 } else { 0 }),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn upsert_indicator_with_meta_db(
    tx: &impl SqlExec,
    territory_id: &str,
    metric_key: &str,
    value: f64,
    unit: &str,
    reference_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<()> {
    let Some(scaled) = checked_scale_metric_x10000(value) else {
        return Ok(());
    };
    upsert_scaled_indicator_with_meta_db(
        tx,
        territory_id,
        metric_key,
        scaled,
        unit,
        reference_year,
        source_name,
        source_url,
        is_provisional,
        reference_period,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn upsert_scaled_indicator_with_meta_db(
    tx: &impl SqlExec,
    territory_id: &str,
    metric_key: &str,
    scaled: i64,
    unit: &str,
    reference_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<()> {
    tx.execute(
        INDICATOR_WITH_META_UPSERT_SQL,
        &[
            SqlParam::from(territory_id),
            SqlParam::from(metric_key),
            SqlParam::Int(scaled),
            SqlParam::from(unit),
            SqlParam::Int(reference_year),
            SqlParam::from(source_name),
            SqlParam::from(source_url),
            SqlParam::Int(if is_provisional { 1 } else { 0 }),
            SqlParam::from(reference_period),
            SqlParam::from(now),
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn persist_brl_metrics_with_meta_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    pairs: &[(&str, Option<f64>)],
    fiscal_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<usize> {
    let mut cnt = 0_usize;
    for &(key, val_opt) in pairs {
        if let Some(v) = val_opt {
            upsert_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                v,
                "BRL",
                fiscal_year,
                source_name,
                source_url,
                is_provisional,
                reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

#[allow(clippy::too_many_arguments)]
fn persist_cents_metrics_with_meta_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    pairs: &[(&str, Option<i128>)],
    fiscal_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<usize> {
    let mut cnt = 0_usize;
    for &(key, cents_opt) in pairs {
        if let Some(scaled) = cents_opt.and_then(checked_cents_to_x10000) {
            upsert_scaled_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                scaled,
                "BRL",
                fiscal_year,
                source_name,
                source_url,
                is_provisional,
                reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rreo_01_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    s: &SiconfiRreo01Summary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_brl_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("rreo_receita_prevista_atualizada_brl", s.receita_prevista_atualizada_brl),
            ("rreo_receita_realizada_brl", s.receita_realizada_brl),
            ("rreo_despesa_dotacao_atualizada_brl", s.despesa_dotacao_atualizada_brl),
            ("rreo_despesa_empenhada_brl", s.despesa_empenhada_brl),
            ("rreo_despesa_liquidada_brl", s.despesa_liquidada_brl),
            ("rreo_despesa_paga_brl", s.despesa_paga_brl),
            ("siconfi_rreo_despesa_paga_brl", s.despesa_paga_brl),
        ],
        s.fiscal_year,
        "Tesouro Nacional — SICONFI (RREO Anexo 01 Oficial)",
        source_url,
        s.is_provisional,
        &s.reference_period,
        now,
    )
}

pub fn persist_siconfi_rreo_subfunc_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    sf: &SiconfiRreo02SubfuncMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_brl_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_subfunc_301_atencao_basica_brl", sf.subfunc_301_atencao_basica_brl),
            ("siconfi_subfunc_302_assist_hospitalar_brl", sf.subfunc_302_assist_hospitalar_brl),
            ("siconfi_subfunc_365_educacao_infantil_brl", sf.subfunc_365_educacao_infantil_brl),
            ("siconfi_subfunc_361_ensino_fundamental_brl", sf.subfunc_361_ensino_fundamental_brl),
            ("siconfi_subfunc_511_saneamento_rural_brl", sf.subfunc_511_saneamento_rural_brl),
            ("siconfi_subfunc_512_saneamento_urbano_brl", sf.subfunc_512_saneamento_urbano_brl),
        ],
        sf.fiscal_year,
        "Tesouro Nacional — SICONFI (RREO Anexo 02 Subfunções Oficial)",
        source_url,
        sf.is_provisional,
        &sf.reference_period,
        now,
    )
}

pub fn persist_siconfi_rgf_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiRgfMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let src = "Tesouro Nacional — SICONFI (RGF Poder Executivo Oficial)";
    let mut cnt = 0_usize;
    for (key, val_opt) in [
        ("rgf_despesa_pessoal_rcl_pct", m.despesa_pessoal_rcl_pct),
        ("rgf_dcl_rcl_pct", m.dcl_rcl_pct),
    ] {
        if let Some(v) = val_opt {
            upsert_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                v,
                "pct",
                m.fiscal_year,
                src,
                source_url,
                m.is_provisional,
                &m.reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rreo_07_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    s: &SiconfiRreo07Summary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_cents_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_rreo07_rp_proc_pagar_brl", s.rp_proc_pagar_cents),
            ("siconfi_rreo07_rp_nao_proc_pagar_brl", s.rp_nao_proc_pagar_cents),
        ],
        s.fiscal_year,
        "Tesouro Nacional — SICONFI (RREO Anexo 07 Oficial)",
        source_url,
        s.is_provisional,
        &s.reference_period,
        now,
    )
}

pub fn persist_siconfi_rgf_05_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiRgf05Metrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_cents_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_rgf05_caixa_bruta_brl", m.caixa_bruta_cents),
            ("siconfi_rgf05_obrigacoes_fin_brl", m.obrigacoes_fin_cents),
            ("siconfi_rgf05_caixa_liquida_brl", m.caixa_liquida_cents),
        ],
        m.fiscal_year,
        "Tesouro Nacional — SICONFI (RGF Anexo 05 Oficial)",
        source_url,
        m.is_provisional,
        &m.reference_period,
        now,
    )
}

/// Persists lateral SICONFI delivery metrics (`siconfi_retificacoes_count` and
/// `siconfi_atraso_entrega_dias`), kept strictly outside `s_gov_ppm`.
pub fn persist_siconfi_extrato_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    fiscal_year: i64,
    ext: &SiconfiExtratoSummary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    if ext.executive_deliveries_count == 0 {
        return Ok(0);
    }
    let src = "Tesouro Nacional — SICONFI (Extrato de Entregas)";
    let yr_str = fiscal_year.to_string();
    let mut cnt = 0_usize;
    upsert_indicator_with_meta_db(
        tx,
        mun_tid,
        "siconfi_retificacoes_count",
        ext.retificacoes_count as f64,
        "retificacoes",
        fiscal_year,
        src,
        source_url,
        false,
        &yr_str,
        now,
    )?;
    cnt += 1;
    if let Some(atraso_dias) = ext.max_atraso_entrega_dias {
        upsert_indicator_with_meta_db(
            tx,
            mun_tid,
            "siconfi_atraso_entrega_dias",
            atraso_dias as f64,
            "dias",
            fiscal_year,
            src,
            source_url,
            false,
            &yr_str,
            now,
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

pub fn persist_siconfi_dca_ab_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiDcaAbMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let yr_str = m.fiscal_year.to_string();
    persist_cents_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_dca_caixa_equivalentes_brl", m.caixa_equivalentes_cents),
            ("siconfi_dca_ativo_circulante_brl", m.ativo_circulante_cents),
            ("siconfi_dca_passivo_circulante_brl", m.passivo_circulante_cents),
        ],
        m.fiscal_year,
        "Tesouro Nacional — SICONFI (DCA-Anexo I-AB Oficial)",
        source_url,
        false,
        &yr_str,
        now,
    )
}
