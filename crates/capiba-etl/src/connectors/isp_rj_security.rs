//! ISP-RJ (`BaseMunicipioMensal.csv`) annual municipal crime statistics connector (Axis C).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, normalize_header_key, parse_br_float,
    parse_delimited_line,
};
use crate::common::http::source_cache_dir;
use crate::connectors::axis_c_common::{
    INDICATOR_UPSERT_SQL, add_opt_f64, load_mun_maps, parse_ibge7_cell,
    resolve_cached_or_download,
};

pub const ISP_RJ_CSV_URL: &str =
    "https://www.ispdados.rj.gov.br/Arquivos/BaseMunicipioMensal.csv";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspRjSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub rows_read: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct IspRjMunYearAgg {
    pub months_seen: BTreeSet<i64>,
    pub hom_doloso: Option<f64>,
    pub cvli: Option<f64>,
    pub letalidade_violenta: Option<f64>,
    pub feminicidio: Option<f64>,
    pub estupro: Option<f64>,
    pub total_roubos: Option<f64>,
    pub total_furtos: Option<f64>,
    pub registro_ocorrencias: Option<f64>,
}

pub(crate) type IspRjAggMap = BTreeMap<(String, i64), IspRjMunYearAgg>;

pub(crate) fn stream_parse_isp_rj_csv<R: BufRead>(
    reader: &mut R,
) -> StoreResult<(usize, IspRjAggMap)> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho ISP-RJ: {e}")))?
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
        .get("fmun_cod")
        .or_else(|| headers.get("cod_mun"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna fmun_cod ausente no CSV ISP-RJ.")))?;
    let i_ano = headers
        .get("ano")
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna ano ausente no CSV ISP-RJ.")))?;
    let i_mes = headers.get("mes").copied();
    let i_hom = headers.get("hom_doloso").copied();
    let i_cvli = headers.get("cvli").copied();
    let i_let = headers.get("letalidade_violenta").copied();
    let i_fem = headers.get("feminicidio").copied();
    let i_est = headers.get("estupro").copied();
    let i_roubos = headers.get("total_roubos").copied();
    let i_furtos = headers.get("total_furtos").copied();
    let i_reg = headers.get("registro_ocorrencias").copied();

    let mut rows_read = 0_usize;
    let mut agg: BTreeMap<(String, i64), IspRjMunYearAgg> = BTreeMap::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ISP-RJ: {e}")))?;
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
        let Some(ano) = get(Some(i_ano)).and_then(|s| s.parse::<i64>().ok()) else {
            continue;
        };
        if !(1990..=2050).contains(&ano) {
            continue;
        }
        let mes = get(i_mes)
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|m| (1..=12).contains(m));

        let entry = agg.entry((ibge7, ano)).or_default();
        if let Some(m) = mes {
            entry.months_seen.insert(m);
        }
        let num = |idx: Option<usize>| -> Option<f64> {
            get(idx)
                .and_then(parse_br_float)
                .filter(|v| *v >= 0.0)
        };
        add_opt_f64(&mut entry.hom_doloso, num(i_hom));
        add_opt_f64(&mut entry.cvli, num(i_cvli));
        add_opt_f64(&mut entry.letalidade_violenta, num(i_let));
        add_opt_f64(&mut entry.feminicidio, num(i_fem));
        add_opt_f64(&mut entry.estupro, num(i_est));
        add_opt_f64(&mut entry.total_roubos, num(i_roubos));
        add_opt_f64(&mut entry.total_furtos, num(i_furtos));
        add_opt_f64(&mut entry.registro_ocorrencias, num(i_reg));
    }

    Ok((rows_read, agg))
}

pub(crate) fn persist_isp_rj_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<(String, i64), IspRjMunYearAgg>,
    payload_sha256: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let (mun_by_ibge, _) = load_mun_maps(db, Some("RJ"))?;
    let now = utc_now_iso();
    let src_name = "ISP-RJ — Instituto de Segurança Pública (BaseMunicipioMensal)";

    let mut by_tid: BTreeMap<String, Vec<(i64, &IspRjMunYearAgg)>> = BTreeMap::new();
    let mut years = BTreeSet::new();
    for ((ibge7, yr), stats) in agg {
        if let Some(tid) = mun_by_ibge.get(ibge7) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
            years.insert(*yr);
        }
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        for (tid, series) in &by_tid {
            let mut latest_yr = 0_i64;
            let mut latest_prov = false;
            let mut latest_period = String::new();
            let mut total_months = 0_i64;

            for (yr, st) in series {
                latest_yr = latest_yr.max(*yr);
                total_months = total_months.saturating_add(st.months_seen.len() as i64);
                let max_m = st.months_seen.iter().copied().max().unwrap_or(12);
                let is_prov = !st.months_seen.is_empty() && st.months_seen.len() < 12;
                let period = if is_prov {
                    format!("{yr}-01..{max_m:02}")
                } else {
                    yr.to_string()
                };
                if *yr == latest_yr {
                    latest_prov = is_prov;
                    latest_period = period.clone();
                }

                for (annual_key, ytd_key, val_opt) in [
                    ("isp_rj_hom_doloso", "isp_rj_hom_doloso_ytd", st.hom_doloso),
                    ("isp_rj_cvli", "isp_rj_cvli_ytd", st.cvli),
                    ("isp_rj_letalidade_violenta", "isp_rj_letalidade_violenta_ytd", st.letalidade_violenta),
                    ("isp_rj_feminicidio", "isp_rj_feminicidio_ytd", st.feminicidio),
                    ("isp_rj_estupro", "isp_rj_estupro_ytd", st.estupro),
                    ("isp_rj_total_roubos", "isp_rj_total_roubos_ytd", st.total_roubos),
                    ("isp_rj_total_furtos", "isp_rj_total_furtos_ytd", st.total_furtos),
                    ("isp_rj_registro_ocorrencias", "isp_rj_registro_ocorrencias_ytd", st.registro_ocorrencias),
                ] {
                    let Some(val) = val_opt else {
                        continue;
                    };
                    let Some(scaled) = checked_scale_metric_x10000(val) else {
                        continue;
                    };
                    let key = if is_prov { ytd_key } else { annual_key };
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from("ocorrencias"),
                            SqlParam::Int(*yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ISP_RJ_CSV_URL),
                            SqlParam::Int(i64::from(is_prov)),
                            SqlParam::from(&period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            let meta = ProvenanceMeta {
                source_total_records: Some(total_months),
                is_truncated: false,
                reference_period: Some(&latest_period),
                is_provisional: latest_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "isp_rj_seguranca",
                "ISP-RJ — Estatísticas Municipais de Segurança Pública",
                "ingested",
                Some(latest_yr),
                total_months,
                Some(ISP_RJ_CSV_URL),
                Some(payload_sha256),
                &format!(
                    "Séries anuais ISP-RJ consolidadas ({total_months} meses em {} ano(s)).",
                    series.len()
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted, years.into_iter().collect()))
}

/// Synchronizes ISP-RJ `BaseMunicipioMensal.csv` (`data/raw/isp_rj/`).
pub async fn sync_isp_rj_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
) -> StoreResult<IspRjSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "isp_rj");
    let csv_path = cache_dir.join("BaseMunicipioMensal.csv");

    let resolved = match resolve_cached_or_download(
        &csv_path,
        &[ISP_RJ_CSV_URL],
        online,
        60,
        false,
    )
    .await
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Ok(IspRjSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(ISP_RJ_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                years_covered: Vec::new(),
                detail: format!(
                    "Cache ISP-RJ ausente em {} e modo offline ativo.",
                    csv_path.display()
                ),
            });
        }
        Err(err) => {
            return Ok(IspRjSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(ISP_RJ_CSV_URL),
                cache_path: None,
                payload_sha256: None,
                rows_read: 0,
                municipalities_updated: 0,
                indicators_upserted: 0,
                years_covered: Vec::new(),
                detail: format!("Falha ao baixar ISP-RJ: {err}"),
            });
        }
    };

    let file = File::open(&resolved.0).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao abrir {}: {e}", resolved.0.display()))
    })?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (rows_read, agg) = stream_parse_isp_rj_csv(&mut reader)?;
    let (muns_updated, indicators_upserted, years_covered) =
        persist_isp_rj_agg_db(db, &agg, &resolved.1)?;

    Ok(IspRjSyncReport {
        status: String::from("ingested"),
        source_url: String::from(ISP_RJ_CSV_URL),
        cache_path: Some(resolved.0.display().to_string()),
        payload_sha256: Some(resolved.1),
        rows_read,
        municipalities_updated: muns_updated,
        indicators_upserted,
        years_covered,
        detail: format!(
            "ISP-RJ ingerido: {rows_read} linhas mensais agregadas em {muns_updated} municípios RJ."
        ),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::io::Cursor;

    use capiba_store::db::{init_schema, open_connection};

    use super::*;

    #[test]
    fn isp_rj_csv_aggregates_ytd_and_omits_missing_cells() {
        let isp_csv = "\
\"fmun_cod\";\"fmun\";\"ano\";\"mes\";\"hom_doloso\";\"cvli\";\"letalidade_violenta\";\"feminicidio\";\"estupro\";\"total_roubos\";\"total_furtos\";\"registro_ocorrencias\"
3304557;\"Rio de Janeiro\";2025;1;50;55;70;2;15;1000;2000;10000
3304557;\"Rio de Janeiro\";2025;2;40;45;60;1;10;900;1800;9000
";
        let (i_rows, i_agg) =
            stream_parse_isp_rj_csv(&mut Cursor::new(isp_csv.as_bytes())).expect("isp");
        assert_eq!(i_rows, 2);
        let rj25 = i_agg.get(&(String::from("3304557"), 2025)).unwrap();
        assert_eq!(rj25.months_seen.len(), 2);
        assert!((rj25.hom_doloso.unwrap() - 90.0).abs() < 1e-6);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-rj', 'br', 'state', 'Rio de Janeiro', '33', '{now}'),
             ('br-rj-rio-de-janeiro', 'br-rj', 'municipality', 'Rio de Janeiro', '3304557', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);

        let (im, ii, yrs) = persist_isp_rj_agg_db(&db, &i_agg, "sha-isp").expect("p isp");
        assert_eq!(im, 1);
        assert_eq!(ii, 8);
        assert_eq!(yrs, vec![2025]);

        let ytd_hom = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_hom_doloso_ytd' AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(ytd_hom.get_i64(0).unwrap(), 900_000);
        assert_eq!(ytd_hom.get_i64(1).unwrap(), 1);

        let mut isp_lines = String::from(
            "\"fmun_cod\";\"fmun\";\"ano\";\"mes\";\"hom_doloso\";\"cvli\";\"letalidade_violenta\";\"feminicidio\";\"estupro\";\"total_roubos\";\"total_furtos\";\"registro_ocorrencias\"\n",
        );
        for m in 1..=12 {
            isp_lines.push_str(&format!(
                "3304557;\"Rio de Janeiro\";2024;{m};10;...;;;-;100;200;1000\n"
            ));
        }
        let (_, isp_agg) =
            stream_parse_isp_rj_csv(&mut Cursor::new(isp_lines.as_bytes())).expect("isp full");
        let rj24 = isp_agg.get(&(String::from("3304557"), 2024)).unwrap();
        assert_eq!(rj24.months_seen.len(), 12);
        assert!(rj24.cvli.is_none());
        assert!(rj24.feminicidio.is_none());
        assert_eq!(rj24.hom_doloso, Some(120.0));
        let (_, isp_ins, _) = persist_isp_rj_agg_db(&db, &isp_agg, "sha-isp-24").expect("p isp 24");
        assert_eq!(isp_ins, 4);
        let cvli_row = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_cvli' AND reference_year = 2024",
                &[],
            )
            .unwrap();
        assert!(cvli_row.is_none());
        let hom_24 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-rj-rio-de-janeiro' AND metric_key = 'isp_rj_hom_doloso' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(hom_24.get_i64(0).unwrap(), 1_200_000);
        assert_eq!(hom_24.get_i64(1).unwrap(), 0);
    }
}
