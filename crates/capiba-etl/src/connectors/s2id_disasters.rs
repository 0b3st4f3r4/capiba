//! Atlas Digital S2iD disasters and municipal decree connector (Axis C).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, normalize_header_key, parse_br_float,
    parse_delimited_line,
};
use crate::common::http::source_cache_dir;
use crate::connectors::axis_c_common::{
    INDICATOR_UPSERT_SQL, load_mun_maps, parse_ibge7_cell, resolve_cached_or_download,
};

pub const S2ID_ATLAS_CSV_URL: &str =
    "https://atlasdigital.mdr.gov.br/arquivos/2026/BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S2idSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub rows_read: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub max_year: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct S2idMunYearAgg {
    pub registros: usize,
    pub reconhecidos: usize,
    pub nao_reconhecidos: usize,
    pub em_analise: usize,
    pub decretos_se: usize,
    pub decretos_ecp: usize,
    pub has_decree_type_col: bool,
    pub danos_humanos_diretos: f64,
    pub obitos: f64,
    pub obitos_observed: bool,
    pub prejuizo_economico_brl: f64,
    pub prejuizo_cr_nominal: f64,
    pub prejuizo_cr_real_nominal: f64,
    pub prejuizo_pre_real_ambiguous: f64,
    pub has_dm: bool,
    pub has_pe: bool,
    pub has_brl_loss: bool,
    pub has_cr_loss: bool,
    pub has_cr_real_loss: bool,
    pub has_pre_real_ambiguous: bool,
    pub maior_evento_brl: Option<f64>,
    pub atraso_registro_dias_sum: i64,
    pub atraso_registro_count: usize,
    pub cobrade_grupos: BTreeMap<String, usize>,
}

pub(crate) type S2idAggMap = BTreeMap<(String, i64), S2idMunYearAgg>;

fn classify_cobrade_group(grupo_raw: Option<&str>, cobrade_raw: Option<&str>) -> &'static str {
    if let Some(raw) = grupo_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_pt_ascii(raw);
        if norm.contains("hidrol") {
            return "hidrologico";
        }
        if norm.contains("climat") {
            return "climatologico";
        }
        if norm.contains("meteor") {
            return "meteorologico";
        }
        if norm.contains("geol") {
            return "geologico";
        }
        if norm.contains("biol") {
            return "biologico";
        }
        if norm.contains("tecnol") {
            return "tecnologico";
        }
        if norm == "outros" || norm == "outro" {
            return "outros";
        }
    }
    if let Some(raw) = cobrade_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let d = digits_only(raw);
        if d.starts_with("11") {
            return "geologico";
        }
        if d.starts_with("12") {
            return "hidrologico";
        }
        if d.starts_with("13") {
            return "meteorologico";
        }
        if d.starts_with("14") {
            return "climatologico";
        }
        if d.starts_with("15") {
            return "biologico";
        }
        if d.starts_with('2') {
            return "tecnologico";
        }
    }
    "nao_classificado"
}

fn parse_s2id_naive_date(raw: &str) -> Option<NaiveDate> {
    let t = raw.trim();
    let head = t.get(0..10)?;
    NaiveDate::parse_from_str(head, "%d/%m/%Y")
        .or_else(|_| NaiveDate::parse_from_str(head, "%Y-%m-%d"))
        .ok()
}

fn extract_year_br_date(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.len() >= 10 {
        if let Some(yr_part) = t.get(6..10)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(y) = yr_part.parse::<i64>()
            && (1990..=2050).contains(&y)
        {
            return Some(y);
        }
        if let Some(yr_part) = t.get(0..4)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(y) = yr_part.parse::<i64>()
            && (1990..=2050).contains(&y)
        {
            return Some(y);
        }
    }
    None
}

pub(crate) fn stream_parse_s2id_csv<R: BufRead>(
    reader: &mut R,
) -> StoreResult<(usize, S2idAggMap)> {
    let mut buf = Vec::with_capacity(8192);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho S2iD: {e}")))?
        == 0
    {
        return Ok((0, BTreeMap::new()));
    }

    let hdr = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&hdr);
    let headers: HashMap<String, usize> = parse_delimited_line(&hdr, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let i_ibge = headers
        .get("cod_ibge_mun")
        .or_else(|| headers.get("codigo_ibge"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Cod_IBGE_Mun ausente no CSV S2iD.")))?;
    let i_data_evento = headers.get("data_evento").copied();
    let i_data_reg = headers.get("data_registro").copied();
    let i_status = headers.get("status").copied();
    let i_tipo_decreto = headers
        .get("tipo_decreto")
        .or_else(|| headers.get("classificacao_decreto"))
        .or_else(|| headers.get("situacao_decreto"))
        .or_else(|| headers.get("tipo_de_decreto"))
        .copied();
    let i_dh = headers.get("dh_total_danos_humanos_diretos").copied();
    let i_dh_mortos = headers.get("dh_mortos").copied();
    let i_grupo = headers
        .get("grupo_de_desastre")
        .or_else(|| headers.get("grupo_desastre"))
        .copied();
    let i_cobrade = headers.get("cobrade").copied();
    let i_dm_val = headers.get("dm_total_danos_materiais").copied();
    let i_pe_total = headers.get("pe_plepr").copied();

    let mut rows_read = 0_usize;
    let mut agg: BTreeMap<(String, i64), S2idMunYearAgg> = BTreeMap::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha S2iD: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;

        let cols = parse_delimited_line(&line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());

        let Some(ibge7) = get(Some(i_ibge)).and_then(parse_ibge7_cell) else {
            continue;
        };
        let year = get(i_data_evento)
            .and_then(extract_year_br_date)
            .or_else(|| get(i_data_reg).and_then(extract_year_br_date));
        let Some(yr) = year else {
            continue;
        };

        let entry = agg.entry((ibge7, yr)).or_default();
        entry.registros += 1;

        let mut is_recognized_decree = false;
        if let Some(st) = get(i_status) {
            let st_norm = normalize_pt_ascii(st);
            if st_norm.contains("nao reconhec") || st_norm.contains("indeferid") {
                entry.nao_reconhecidos += 1;
            } else if st_norm.contains("em analise") || st_norm.contains("analise") || st_norm.contains("em instrucao") {
                entry.em_analise += 1;
            } else if st_norm.contains("reconhec") || st_norm.contains("homolog") {
                entry.reconhecidos += 1;
                is_recognized_decree = true;
            }
        }
        if let Some(tipo_raw) = get(i_tipo_decreto) {
            let tipo_norm = normalize_pt_ascii(tipo_raw);
            if !tipo_norm.is_empty() {
                entry.has_decree_type_col = true;
                if is_recognized_decree || i_status.is_none() {
                    if tipo_norm == "se"
                        || tipo_norm.contains("situacao de emergencia")
                        || tipo_norm.contains("situacao emergencia")
                    {
                        entry.decretos_se += 1;
                    } else if tipo_norm == "ecp" || tipo_norm.contains("calamidade") {
                        entry.decretos_ecp += 1;
                    }
                }
            }
        }
        if let Some(dh) = get(i_dh).and_then(parse_br_float)
            && dh >= 0.0
        {
            entry.danos_humanos_diretos += dh;
        }
        if let Some(mortos) = get(i_dh_mortos).and_then(parse_br_float)
            && mortos >= 0.0
        {
            entry.obitos += mortos;
            entry.obitos_observed = true;
        }
        let grp = classify_cobrade_group(get(i_grupo), get(i_cobrade));
        *entry.cobrade_grupos.entry(grp.to_owned()).or_insert(0) += 1;
        if let (Some(ev_raw), Some(reg_raw)) = (get(i_data_evento), get(i_data_reg))
            && let (Some(ev_d), Some(reg_d)) =
                (parse_s2id_naive_date(ev_raw), parse_s2id_naive_date(reg_raw))
        {
            let delay_days = (reg_d - ev_d).num_days();
            if delay_days >= 0 {
                entry.atraso_registro_dias_sum += delay_days;
                entry.atraso_registro_count += 1;
            }
        }
        let ev_date = get(i_data_evento)
            .and_then(parse_s2id_naive_date)
            .or_else(|| get(i_data_reg).and_then(parse_s2id_naive_date));
        let real_start = NaiveDate::from_ymd_opt(1994, 7, 1).expect("1994-07-01");
        let cr_real_start = NaiveDate::from_ymd_opt(1993, 8, 1).expect("1993-08-01");

        let dm = get(i_dm_val)
            .and_then(parse_br_float)
            .filter(|v| v.is_finite() && *v >= 0.0);
        let pe = get(i_pe_total)
            .and_then(parse_br_float)
            .filter(|v| v.is_finite() && *v >= 0.0);
        if dm.is_some() || pe.is_some() {
            entry.has_dm |= dm.is_some();
            entry.has_pe |= pe.is_some();
            let event_loss = dm.unwrap_or(0.0) + pe.unwrap_or(0.0);
            let is_real_regime = ev_date.map_or(yr >= 1995, |d| d >= real_start);
            let is_cr_real_regime = ev_date.map_or(yr == 1994, |d| d >= cr_real_start && d < real_start);
            if is_real_regime {
                entry.has_brl_loss = true;
                entry.prejuizo_economico_brl += event_loss;
                entry.maior_evento_brl = Some(
                    entry
                        .maior_evento_brl
                        .map_or(event_loss, |cur| cur.max(event_loss)),
                );
            } else if is_cr_real_regime {
                entry.has_cr_real_loss = true;
                entry.prejuizo_cr_real_nominal += event_loss;
            } else if ev_date.is_some() {
                entry.has_cr_loss = true;
                entry.prejuizo_cr_nominal += event_loss;
            } else {
                entry.has_pre_real_ambiguous = true;
                entry.prejuizo_pre_real_ambiguous += event_loss;
            }
        }
    }

    Ok((rows_read, agg))
}

pub(crate) fn persist_s2id_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<(String, i64), S2idMunYearAgg>,
    payload_sha256: &str,
    uf_filter: Option<&str>,
) -> StoreResult<(usize, usize, Option<i64>)> {
    let (mun_by_ibge, _) = load_mun_maps(db, uf_filter)?;
    let max_year = agg.keys().map(|(_, yr)| *yr).max();
    let closed_ref_year = agg
        .keys()
        .map(|(_, yr)| *yr)
        .filter(|yr| !max_year.is_some_and(|my| *yr == my && my >= 2025))
        .max();
    let now = utc_now_iso();
    let src_name = "MDR / Defesa Civil — Atlas Digital S2iD (1991–2025)";

    let mut by_tid: BTreeMap<String, Vec<(i64, &S2idMunYearAgg)>> = BTreeMap::new();
    for ((ibge7, yr), stats) in agg {
        if let Some(tid) = mun_by_ibge.get(ibge7) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
        }
    }

    let mut all_tids: BTreeSet<String> = mun_by_ibge.values().cloned().collect();
    for tid in by_tid.keys() {
        all_tids.insert(tid.clone());
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        tx.execute(
            "DELETE FROM territory_indicators WHERE metric_key IN ('s2id_prejuizo_economico_brl', 's2id_maior_evento_brl') AND reference_year <= 1993",
            &[],
        )?;
        for tid in &all_tids {
            let has_1994_brl = by_tid
                .get(tid)
                .is_some_and(|series| series.iter().any(|(yr, st)| *yr == 1994 && st.has_brl_loss));
            if !has_1994_brl {
                tx.execute(
                    "DELETE FROM territory_indicators WHERE territory_id = ?1 AND metric_key IN ('s2id_prejuizo_economico_brl', 's2id_maior_evento_brl') AND reference_year = 1994",
                    &[SqlParam::from(tid.as_str())],
                )?;
            }
            if let Some(series) = by_tid.get(tid) {
                let mut total_recs = 0_i64;
                let mut latest_yr = 0_i64;
                let mut has_provisional = false;
                let mut saw_closed_ref = false;

                for (yr, st) in series {
                    latest_yr = latest_yr.max(*yr);
                    if closed_ref_year == Some(*yr) {
                        saw_closed_ref = true;
                    }
                    total_recs = total_recs.saturating_add(st.registros as i64);
                    let is_prov = max_year.is_some_and(|my| *yr == my && my >= 2025);
                    has_provisional |= is_prov;
                    let yr_str = yr.to_string();

                    let mut metrics: Vec<(String, f64, &'static str)> = vec![
                        (String::from("s2id_desastres_registros"), st.registros as f64, "ocorrencias"),
                        (String::from("s2id_desastres_reconhecidos"), st.reconhecidos as f64, "decretos"),
                        (String::from("s2id_decretos_nao_reconhecidos"), st.nao_reconhecidos as f64, "decretos"),
                        (String::from("s2id_decretos_em_analise"), st.em_analise as f64, "decretos"),
                        (String::from("s2id_danos_humanos_diretos"), st.danos_humanos_diretos, "pessoas"),
                    ];
                    if st.has_decree_type_col {
                        metrics.push((String::from("s2id_decretos_se"), st.decretos_se as f64, "decretos"));
                        metrics.push((String::from("s2id_decretos_ecp"), st.decretos_ecp as f64, "decretos"));
                    }
                    if st.obitos_observed {
                        metrics.push((String::from("s2id_obitos"), st.obitos, "obitos"));
                    }
                    if st.has_dm || st.has_pe {
                        // Regimes monetários separados por corte real (`1994-07-01` = BRL; `1993-08-01..1994-06-30` = CR$; `< 1993-08-01` = Cr$).
                        if st.has_brl_loss {
                            metrics.push((
                                String::from("s2id_prejuizo_economico_brl"),
                                st.prejuizo_economico_brl,
                                "BRL",
                            ));
                            if let Some(maior_ev) = st.maior_evento_brl {
                                metrics.push((
                                    String::from("s2id_maior_evento_brl"),
                                    maior_ev,
                                    "BRL",
                                ));
                            }
                        }
                        if st.has_cr_loss {
                            metrics.push((
                                String::from("s2id_prejuizo_economico_cr_nominal"),
                                st.prejuizo_cr_nominal,
                                "Cr$",
                            ));
                        }
                        if st.has_cr_real_loss {
                            metrics.push((
                                String::from("s2id_prejuizo_economico_cr_real_nominal"),
                                st.prejuizo_cr_real_nominal,
                                "CR$",
                            ));
                        }
                        if (1991..=1994).contains(yr) {
                            let pre_real_regimes = usize::from(st.has_cr_loss)
                                + usize::from(st.has_cr_real_loss)
                                + usize::from(st.has_pre_real_ambiguous);
                            if pre_real_regimes == 1 {
                                let nominal = if st.has_cr_loss {
                                    st.prejuizo_cr_nominal
                                } else if st.has_cr_real_loss {
                                    st.prejuizo_cr_real_nominal
                                } else {
                                    st.prejuizo_pre_real_ambiguous
                                };
                                metrics.push((
                                    String::from("s2id_prejuizo_economico_pre_real_nominal"),
                                    nominal,
                                    "moeda_pre_real",
                                ));
                            }
                        }
                    }
                    if st.atraso_registro_count > 0 {
                        metrics.push((
                            String::from("s2id_atraso_registro_medio_dias"),
                            (st.atraso_registro_dias_sum as f64) / (st.atraso_registro_count as f64),
                            "dias",
                        ));
                    }
                    for (grupo, cnt) in &st.cobrade_grupos {
                        if *cnt > 0 {
                            metrics.push((
                                format!("s2id_cobrade_{grupo}_registros"),
                                *cnt as f64,
                                "ocorrencias",
                            ));
                        }
                    }

                    for (key, val, unit) in &metrics {
                        let Some(scaled) = checked_scale_metric_x10000(*val) else {
                            continue;
                        };
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key.as_str()),
                                SqlParam::Int(scaled),
                                SqlParam::from(*unit),
                                SqlParam::Int(*yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let mut prov_yr = latest_yr;
                if let Some(closed_yr) = closed_ref_year
                    && !saw_closed_ref
                {
                    prov_yr = prov_yr.max(closed_yr);
                    let yr_str = closed_yr.to_string();
                    for (key, unit) in [
                        ("s2id_desastres_registros", "ocorrencias"),
                        ("s2id_desastres_reconhecidos", "decretos"),
                    ] {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(0),
                                SqlParam::from(unit),
                                SqlParam::Int(closed_yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(0),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let period = prov_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(total_recs),
                    is_truncated: false,
                    reference_period: Some(&period),
                    is_provisional: has_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "s2id_atlas_desastres",
                    "MDR — Atlas Digital de Desastres S2iD (1991–2025)",
                    "ingested",
                    Some(prov_yr),
                    total_recs,
                    Some(S2ID_ATLAS_CSV_URL),
                    Some(payload_sha256),
                    &format!(
                        "{total_recs} registros S2iD agregados em {} ano(s).",
                        series.len()
                    ),
                    &now,
                    &meta,
                )?;
            } else if !agg.is_empty() {
                if let Some(closed_yr) = closed_ref_year {
                    let yr_str = closed_yr.to_string();
                    for (key, unit) in [
                        ("s2id_desastres_registros", "ocorrencias"),
                        ("s2id_desastres_reconhecidos", "decretos"),
                    ] {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(0),
                                SqlParam::from(unit),
                                SqlParam::Int(closed_yr),
                                SqlParam::from(src_name),
                                SqlParam::from(S2ID_ATLAS_CSV_URL),
                                SqlParam::Int(0),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let prov_yr = closed_ref_year.or(max_year);
                let period_str = prov_yr.map(|y| y.to_string());
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: period_str.as_deref(),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "s2id_atlas_desastres",
                    "MDR — Atlas Digital de Desastres S2iD (1991–2025)",
                    "measured_zero",
                    prov_yr,
                    0,
                    Some(S2ID_ATLAS_CSV_URL),
                    Some(payload_sha256),
                    "Base oficial Atlas Digital S2iD sem ocorrências registradas até o último exercício fechado (zero medido).",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted, max_year))
}

/// Synchronizes Atlas Digital S2iD (`data/raw/s2id/`).
pub async fn sync_atlas_s2id_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<S2idSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "s2id");
    let csv_path = cache_dir.join("BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv");

    let resolved = match resolve_cached_or_download(
        &csv_path,
        &[S2ID_ATLAS_CSV_URL],
        online,
        120,
        false,
    )
    .await
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Ok(S2idSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(S2ID_ATLAS_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                max_year: None,
                detail: format!(
                    "Cache S2iD ausente em {} e modo offline ativo.",
                    csv_path.display()
                ),
            });
        }
        Err(err) => {
            return Ok(S2idSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(S2ID_ATLAS_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                max_year: None,
                detail: format!("Falha ao baixar Atlas S2iD: {err}"),
            });
        }
    };

    let file = File::open(&resolved.0).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", resolved.0.display()))
    })?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (rows_read, agg) = stream_parse_s2id_csv(&mut reader)?;
    let (muns_updated, indicators_upserted, max_year) =
        persist_s2id_agg_db(db, &agg, &resolved.1, uf_filter)?;

    Ok(S2idSyncReport {
        status: String::from("ingested"),
        source_url: String::from(S2ID_ATLAS_CSV_URL),
        cache_path: Some(resolved.0.display().to_string()),
        payload_sha256: Some(resolved.1),
        rows_read,
        municipalities_updated: muns_updated,
        indicators_upserted,
        max_year,
        detail: format!(
            "Atlas S2iD ingerido: {rows_read} linhas, {indicators_upserted} indicadores em {muns_updated} municípios."
        ),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::io::Cursor;

    use capiba_store::db::{init_schema, open_connection};

    use super::*;

    #[test]
    fn s2id_csv_aggregates_and_flags_provisional_latest_year() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P1;Recife;PE;10/05/2024;09/05/2024;2611606;Reconhecido;120;50000.50;10000.25
P2;Recife;PE;10/02/2025;09/02/2025;2611606;Registro;5;0;0
";
        let (s_rows, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        assert_eq!(s_rows, 2);
        let a24 = s_agg.get(&(String::from("2611606"), 2024)).unwrap();
        assert_eq!(a24.reconhecidos, 1);
        assert!((a24.prejuizo_economico_brl - 60000.75).abs() < 1e-6);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-rj', 'br', 'state', 'Rio de Janeiro', '33', '{now}'),
             ('br-rj-rio-de-janeiro', 'br-rj', 'municipality', 'Rio de Janeiro', '3304557', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        let (sm, si, my) = persist_s2id_agg_db(&db, &s_agg, "sha-s2id", None).expect("p s2id");
        assert_eq!(sm, 1);
        assert_eq!(si, 20);
        assert_eq!(my, Some(2025));

        let rj_prov = db
            .query_opt(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND source_code = 's2id_atlas_desastres'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(rj_prov.get_string(0).unwrap(), "measured_zero");
        assert_eq!(rj_prov.get_i64(1).unwrap(), 0);

        let prov_rows = db
            .query_rows(
                "SELECT reference_year, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_desastres_registros'
                 ORDER BY reference_year ASC",
                &[],
            )
            .expect("q prov");
        assert_eq!(prov_rows[0].get_i64(0).unwrap(), 2024);
        assert_eq!(prov_rows[0].get_i64(1).unwrap(), 0);
        assert_eq!(prov_rows[1].get_i64(0).unwrap(), 2025);
        assert_eq!(prov_rows[1].get_i64(1).unwrap(), 1);
    }

    #[test]
    fn s2id_segregates_pre_real_and_extracts_obitos_and_cobrade() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;Grupo_de_Desastre;COBRADE;DH_MORTOS;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P93;Recife;PE;10/05/1993;09/05/1993;2611606;Reconhecido;Hidrológico;12100;2;100;500000;100000
P95;Recife;PE;10/05/1995;09/05/1995;2611606;Reconhecido;Climatológico;14110;0;50;2000;500
";
        let (rows_read, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        assert_eq!(rows_read, 2);
        let a93 = s_agg.get(&(String::from("2611606"), 1993)).unwrap();
        assert!(a93.obitos_observed);
        assert!((a93.obitos - 2.0).abs() < 1e-6);
        assert_eq!(a93.cobrade_grupos.get("hidrologico"), Some(&1));

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &s_agg, "sha-s2id-pr", Some("PE")).expect("persist s2id");

        let brl_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 1993",
                &[],
            )
            .unwrap();
        assert!(brl_93.is_none());
        let pre_real_93 = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_pre_real_nominal' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(pre_real_93.get_i64(0).unwrap(), 6_000_000_000);
        assert_eq!(pre_real_93.get_string(1).unwrap(), "moeda_pre_real");

        let brl_95 = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 1995",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(brl_95.get_i64(0).unwrap(), 25_000_000);
        assert_eq!(brl_95.get_string(1).unwrap(), "BRL");

        let obitos_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_obitos' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(obitos_93, 20_000);

        let cobrade_93 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_cobrade_hidrologico_registros' AND reference_year = 1993",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(cobrade_93, 10_000);
    }

    #[test]
    fn s2id_missing_dm_pe_omits_zero_tracks_max_event_and_purges_pre_real_brl() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P_MISS;Olinda;PE;10/05/2024;09/05/2024;2609600;Reconhecido;10;;
P_EV1;Recife;PE;10/01/2024;09/01/2024;2611606;Reconhecido;20;10000;5000
P_EV2;Recife;PE;10/03/2024;09/03/2024;2611606;Reconhecido;30;40000;
P_EV3;Recife;PE;10/06/2024;09/06/2024;2611606;Reconhecido;5;;2000
";
        let (_, s_agg) =
            stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");
        let olinda = s_agg.get(&(String::from("2609600"), 2024)).unwrap();
        assert!(!olinda.has_dm);
        assert!(!olinda.has_pe);
        assert!(olinda.maior_evento_brl.is_none());

        let recife = s_agg.get(&(String::from("2611606"), 2024)).unwrap();
        assert!(recife.has_dm);
        assert!(recife.has_pe);
        assert!((recife.prejuizo_economico_brl - 57000.0).abs() < 1e-6);
        assert!((recife.maior_evento_brl.unwrap() - 40000.0).abs() < 1e-6);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');
             INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, is_provisional, reference_period, updated_at
             ) VALUES (
                'br-pe-recife', 's2id_prejuizo_economico_brl', 9990000, 'BRL', 1993,
                'legacy', 'https://example.invalid', 0, '1993', '{now}'
             );"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &s_agg, "sha-s2id-missing", Some("PE")).expect("persist");

        let legacy = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE metric_key = 's2id_prejuizo_economico_brl' AND reference_year <= 1994",
                &[],
            )
            .unwrap();
        assert!(legacy.is_none());

        let olinda_brl = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_prejuizo_economico_brl'",
                &[],
            )
            .unwrap();
        assert!(olinda_brl.is_none());
        let olinda_max = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_maior_evento_brl'",
                &[],
            )
            .unwrap();
        assert!(olinda_max.is_none());

        let recife_sum = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_prejuizo_economico_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_sum, 570_000_000);
        let recife_max = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 's2id_maior_evento_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_max, 400_000_000);
    }

    #[test]
    fn s2id_emits_unclassified_cobrade_delay_and_updates_prov_year_for_closed_zero() {
        let csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;Grupo_de_Desastre;COBRADE;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P1;Olinda;PE;20/05/2010;10/05/2010;2609600;Reconhecido;;;5;100;0
P2;Recife;PE;12/05/2024;10/05/2024;2611606;Reconhecido;Hidrológico;12100;10;200;0
";
        let (_, agg) = stream_parse_s2id_csv(&mut Cursor::new(csv.as_bytes())).expect("parse");
        let olinda_2010 = agg.get(&(String::from("2609600"), 2010)).unwrap();
        assert_eq!(olinda_2010.cobrade_grupos.get("nao_classificado"), Some(&1));
        assert_eq!(olinda_2010.atraso_registro_dias_sum, 10);
        assert_eq!(olinda_2010.atraso_registro_count, 1);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &agg, "sha-s2id-fix", Some("PE")).expect("persist");

        let unclass = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_cobrade_nao_classificado_registros' AND reference_year = 2010",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(unclass, 10_000);

        let delay = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 's2id_atraso_registro_medio_dias' AND reference_year = 2010",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(delay, 100_000);

        let (prov_yr, prov_period): (Option<i64>, Option<String>) = db
            .query_opt(
                "SELECT reference_year, reference_period FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 's2id_atlas_desastres'",
                &[],
            )
            .unwrap()
            .map(|r| (r.get_opt_i64(0).unwrap(), r.get_opt_string(1).unwrap()))
            .unwrap();
        assert_eq!(prov_yr, Some(2024));
        assert_eq!(prov_period.as_deref(), Some("2024"));
    }

    #[test]
    fn s2id_status_whitelist_excludes_plain_registro_and_splits_nao_reconhecido_em_analise() {
        let csv = concat!(
            "Cod_IBGE_Mun;Data_Evento;Status;Tipo_Decreto;DH_total_danos_humanos_diretos\n",
            "2611606;10/01/2024;Reconhecido;SE;5\n",
            "2611606;11/01/2024;Registro com decreto nao publicado;SE;2\n",
            "2611606;12/01/2024;Não Reconhecido;ECP;1\n",
            "2611606;13/01/2024;Em Análise;;3\n",
            "2611606;14/01/2024;Homologado;Estado de Calamidade Pública;4\n",
        );
        let (rows, agg) = stream_parse_s2id_csv(&mut csv.as_bytes()).expect("s2id parse");
        assert_eq!(rows, 5);
        let st = agg.get(&(String::from("2611606"), 2024)).expect("2024");
        assert_eq!(st.registros, 5);
        assert_eq!(st.reconhecidos, 2);
        assert_eq!(st.nao_reconhecidos, 1);
        assert_eq!(st.em_analise, 1);
        assert!(st.has_decree_type_col);
        assert_eq!(st.decretos_se, 1);
        assert_eq!(st.decretos_ecp, 1);
    }

    #[test]
    fn segregates_monetary_regimes_across_1993_and_1994_07_01_cutoffs() {
        let s2id_csv = "\
Protocolo_S2iD;Nome_Municipio;Sigla_UF;Data_Registro;Data_Evento;Cod_IBGE_Mun;Status;DH_total_danos_humanos_diretos;DM_total_danos_materiais;PE_PLePR
P_CR_93;Recife;PE;10/05/1993;09/05/1993;2611606;Reconhecido;1;500000;
P_CRREAL_93;Recife;PE;10/09/1993;09/09/1993;2611606;Reconhecido;1;2000;
P_CRREAL_94;Recife;PE;10/03/1994;09/03/1994;2611606;Reconhecido;1;3000;
P_BRL_94;Recife;PE;10/08/1994;09/08/1994;2611606;Reconhecido;1;400;100
";
        let (_, s_agg) = stream_parse_s2id_csv(&mut Cursor::new(s2id_csv.as_bytes())).expect("s2id");

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        persist_s2id_agg_db(&db, &s_agg, "sha-s2id-regimes", Some("PE")).expect("persist");

        let query_metric = |key: &str, yr: i64| -> Option<(i64, String)> {
            db.query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = ?1 AND reference_year = ?2",
                &[SqlParam::from(key), SqlParam::Int(yr)],
            )
            .unwrap()
            .map(|r| (r.get_i64(0).unwrap(), r.get_string(1).unwrap()))
        };

        // 1993 teve Cr$ (antes 1993-08-01) E CR$ (a partir de 1993-08-01): nunca somar regimes diferentes!
        assert_eq!(query_metric("s2id_prejuizo_economico_cr_nominal", 1993), Some((5_000_000_000, String::from("Cr$"))));
        assert_eq!(query_metric("s2id_prejuizo_economico_cr_real_nominal", 1993), Some((20_000_000, String::from("CR$"))));
        assert!(query_metric("s2id_prejuizo_economico_pre_real_nominal", 1993).is_none());
        assert!(query_metric("s2id_prejuizo_economico_brl", 1993).is_none());

        // 1994 separa CR$ (pré-1994-07-01) de BRL (pós-1994-07-01)
        assert_eq!(query_metric("s2id_prejuizo_economico_cr_real_nominal", 1994), Some((30_000_000, String::from("CR$"))));
        assert_eq!(query_metric("s2id_prejuizo_economico_pre_real_nominal", 1994), Some((30_000_000, String::from("moeda_pre_real"))));
        assert_eq!(query_metric("s2id_prejuizo_economico_brl", 1994), Some((5_000_000, String::from("BRL"))));
    }
}
