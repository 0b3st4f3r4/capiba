//! Conector Oficial IBGE Censo 2022 SIDRA Extras em Lote Nacional (`N6[all]`) — Eixo C.
//!
//! Coleta em 1 requisição por tabela todos os 5.570 municípios brasileiros:
//! - Tabela `6803`: Abastecimento de água por rede geral (%)
//! - Tabela `6805`: Esgotamento sanitário adequado (%)
//! - Tabela `6892`: Coleta de lixo (%)
//! - Tabela `9543`: Taxa de alfabetização 15+ (%)
//! - Tabela `9578`: População quilombola (absoluta e %)
//! - Tabela `9718`: População indígena (absoluta e %)
//! - Tabela `9883`: Favelas e Comunidades Urbanas (quantidade de aglomerados)

use std::collections::{BTreeSet, HashMap};

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};

pub const IBGE_AGUA_6803_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/6803/periodos/2022/variaveis/1000381?localidades=N6[all]&classificacao=1821[72144]";
pub const IBGE_ESGOTO_6805_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/6805/periodos/2022/variaveis/1000381?localidades=N6[all]&classificacao=11558[46290]";
pub const IBGE_LIXO_6892_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/6892/periodos/2022/variaveis/1000381?localidades=N6[all]&classificacao=67[2520]";
pub const IBGE_ALFABETIZACAO_9543_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/9543/periodos/2022/variaveis/2513?localidades=N6[all]";
pub const IBGE_QUILOMBOLA_9578_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/9578/periodos/2022/variaveis/4709|1004709?localidades=N6[all]";
pub const IBGE_INDIGENA_9718_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/9718/periodos/2022/variaveis/350|1000350?localidades=N6[all]";
pub const IBGE_FAVELAS_9883_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/9883/periodos/2022/variaveis/9910?localidades=N6[all]";

#[derive(Debug, Clone)]
pub struct ExtraMetricPoint {
    pub ibge7: String,
    pub metric_key: &'static str,
    pub value: f64,
    pub unit: &'static str,
    pub source_name: &'static str,
    pub source_url: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeExtrasSyncReport {
    pub tables_succeeded: usize,
    pub municipalities_touched: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
}

/// Faz parsing de célula SIDRA: `"-"` é zero medido (`0.0`); `".."`, `"..."`, `"X"` são ausências (`None`).
fn parse_sidra_cell(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t == "-" {
        return Some(0.0);
    }
    if t.is_empty() || matches!(t, ".." | "..." | "X" | "x") {
        return None;
    }
    t.replace(',', ".")
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

/// Faz o parsing de resposta JSON do IBGE Agregados v3 (`N6[all]`) mapeando `(var_id -> metric_key, unit)`.
pub(crate) fn parse_ibge_sidra_vars_payload(
    raw_bytes: &[u8],
    var_specs: &[(&str, &'static str, &'static str)],
    source_name: &'static str,
    source_url: &'static str,
) -> Vec<ExtraMetricPoint> {
    let Ok(Value::Array(vars)) = serde_json::from_slice::<Value>(raw_bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for var_obj in vars {
        let var_id = match var_obj.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => continue,
        };
        let Some(&(_, metric_key, unit)) = var_specs.iter().find(|&&(vid, _, _)| vid == var_id) else {
            continue;
        };
        let Some(series) = var_obj
            .pointer("/resultados/0/series")
            .and_then(Value::as_array)
        else {
            continue;
        };
        for s in series {
            let Some(ibge7) = s.pointer("/localidade/id").and_then(Value::as_str) else {
                continue;
            };
            if ibge7.len() != 7 {
                continue;
            }
            let Some(val) = s
                .pointer("/serie/2022")
                .and_then(Value::as_str)
                .and_then(parse_sidra_cell)
            else {
                continue;
            };
            out.push(ExtraMetricPoint {
                ibge7: ibge7.to_owned(),
                metric_key,
                value: val,
                unit,
                source_name,
                source_url,
            });
        }
    }
    out
}

pub fn persist_ibge_extras_points_db(
    db: &CivicSqlDb,
    points: &[ExtraMetricPoint],
    payload_sha256: &str,
) -> StoreResult<IbgeExtrasSyncReport> {
    persist_ibge_extras_points_with_trunc_db(db, points, payload_sha256, false)
}

pub(crate) fn persist_ibge_extras_points_with_trunc_db(
    db: &CivicSqlDb,
    points: &[ExtraMetricPoint],
    payload_sha256: &str,
    is_truncated: bool,
) -> StoreResult<IbgeExtrasSyncReport> {
    let mun_by_ibge: HashMap<String, String> = db
        .query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let now = utc_now_iso();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut counts_by_tid: HashMap<String, i64> = HashMap::new();
    let mut urls_by_tid: HashMap<String, BTreeSet<&'static str>> = HashMap::new();
    let mut upserted = 0_usize;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 2022, ?5, ?6, ?7)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    db.in_transaction(|tx| {
        for pt in points {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            let Some(scaled) = crate::common::checked_scale_metric_x10000(pt.value) else {
                continue;
            };
            tx.execute(
                ind_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from(pt.metric_key),
                    SqlParam::Int(scaled),
                    SqlParam::from(pt.unit),
                    SqlParam::from(pt.source_name),
                    SqlParam::from(pt.source_url),
                    SqlParam::from(&now),
                ],
            )?;
            upserted += 1;
            touched.insert(tid.clone());
            *counts_by_tid.entry(tid.clone()).or_insert(0) += 1;
            urls_by_tid
                .entry(tid.clone())
                .or_default()
                .insert(pt.source_url);
        }

        for (tid, cnt) in &counts_by_tid {
            let actual_urls = urls_by_tid
                .get(tid)
                .map(|urls| urls.iter().copied().collect::<Vec<_>>().join(" | "))
                .filter(|s| !s.is_empty());
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt),
                is_truncated,
                reference_period: Some("2022"),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "ibge_censo2022_extras",
                "IBGE Censo 2022 — Água, Lixo, Quilombolas, Indígenas e Favelas (SIDRA Lote)",
                "ingested",
                Some(2022),
                *cnt,
                actual_urls.as_deref(),
                Some(payload_sha256),
                &format!(
                    "{cnt} métricas territoriais extras do Censo 2022 ingeridas em lote N6[all] ({}).",
                    actual_urls.as_deref().unwrap_or("SIDRA")
                ),
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok(IbgeExtrasSyncReport {
        tables_succeeded: 0,
        municipalities_touched: touched.len(),
        indicators_upserted: upserted,
        payload_sha256: Some(payload_sha256.to_owned()),
    })
}

/// Baixa todas as tabelas extras do Censo 2022 SIDRA (`N6[all]`) e grava em `territory_indicators`.
pub async fn sync_ibge_censo_extras_db(
    db: &CivicSqlDb,
    online: bool,
) -> StoreResult<IbgeExtrasSyncReport> {
    db.init_schema()?;
    if !online {
        return Ok(IbgeExtrasSyncReport {
            tables_succeeded: 0,
            municipalities_touched: 0,
            indicators_upserted: 0,
            payload_sha256: None,
        });
    }

    let client = build_http_client(45)
        .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP IBGE Extras: {e}")))?;

    type Spec<'a> = (&'a str, &'a [(&'a str, &'static str, &'static str)], &'static str);
    let specs: [Spec<'_>; 7] = [
        (
            IBGE_AGUA_6803_URL,
            &[("1000381", "abastecimento_agua_rede_pct", "pct")],
            "IBGE Censo Demográfico 2022 — Abastecimento de Água (Tabela 6803)",
        ),
        (
            IBGE_ESGOTO_6805_URL,
            &[("1000381", "saneamento_adequado_pct", "%")],
            "IBGE Censo Demográfico 2022 (API Oficial)",
        ),
        (
            IBGE_LIXO_6892_URL,
            &[("1000381", "coleta_lixo_pct", "pct")],
            "IBGE Censo Demográfico 2022 — Coleta de Lixo (Tabela 6892)",
        ),
        (
            IBGE_ALFABETIZACAO_9543_URL,
            &[("2513", "taxa_alfabetizacao_pct", "%")],
            "IBGE Censo Demográfico 2022 (API Oficial)",
        ),
        (
            IBGE_QUILOMBOLA_9578_URL,
            &[
                ("4709", "populacao_quilombola", "hab"),
                ("1004709", "populacao_quilombola_pct", "pct"),
            ],
            "IBGE Censo Demográfico 2022 — População Quilombola (Tabela 9578)",
        ),
        (
            IBGE_INDIGENA_9718_URL,
            &[
                ("350", "populacao_indigena", "hab"),
                ("1000350", "populacao_indigena_pct", "pct"),
            ],
            "IBGE Censo Demográfico 2022 — População Indígena (Tabela 9718)",
        ),
        (
            IBGE_FAVELAS_9883_URL,
            &[("9910", "favelas_comunidades_urbanas_qtd", "unidades")],
            "IBGE Censo Demográfico 2022 — Favelas e Comunidades Urbanas (Tabela 9883)",
        ),
    ];

    let mut all_points = Vec::new();
    let mut combined_bytes = Vec::new();
    let mut tables_succeeded = 0_usize;

    for (url, var_specs, src_name) in specs {
        if let Ok((status, bytes)) = get_bytes_with_retry(&client, url, &[], 2).await
            && (200..300).contains(&status)
        {
            let pts = parse_ibge_sidra_vars_payload(&bytes, var_specs, src_name, url);
            if !pts.is_empty() {
                tables_succeeded += 1;
                combined_bytes.extend_from_slice(&bytes);
                all_points.extend(pts);
            }
        }
    }

    if all_points.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "Nenhuma tabela extra do IBGE SIDRA respondeu HTTP 200.",
        )));
    }

    let hash = sha256_hex(&combined_bytes);
    let is_truncated = tables_succeeded < specs.len();
    let mut rep = persist_ibge_extras_points_with_trunc_db(db, &all_points, &hash, is_truncated)?;
    rep.tables_succeeded = tables_succeeded;
    Ok(rep)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parses_sidra_extras_and_persists_indicators_with_provenance() {
        let fixture = br#"[
            {
                "id": "4709",
                "resultados": [{
                    "series": [
                        {"localidade": {"id": "2611606"}, "serie": {"2022": "1234"}},
                        {"localidade": {"id": "3550308"}, "serie": {"2022": "-"}},
                        {"localidade": {"id": "3304557"}, "serie": {"2022": "..."}},
                        {"localidade": {"id": "2927408"}, "serie": {"2022": "X"}}
                    ]
                }]
            },
            {
                "id": "1004709",
                "resultados": [{
                    "series": [
                        {"localidade": {"id": "2611606"}, "serie": {"2022": "0.08"}},
                        {"localidade": {"id": "3550308"}, "serie": {"2022": ".."}}
                    ]
                }]
            }
        ]"#;
        let pts = parse_ibge_sidra_vars_payload(
            fixture,
            &[
                ("4709", "populacao_quilombola", "hab"),
                ("1004709", "populacao_quilombola_pct", "pct"),
            ],
            "IBGE Quilombola 9578",
            IBGE_QUILOMBOLA_9578_URL,
        );
        // "-" is measured 0.0; "..", "...", "X" are omitted
        assert_eq!(pts.len(), 3);
        let sp_zero = pts.iter().find(|p| p.ibge7 == "3550308").expect("sp zero");
        assert!((sp_zero.value - 0.0).abs() < 1e-9);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                 ('br-sp-sao-paulo', NULL, 'municipality', 'São Paulo', '3550308', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_ibge_extras_points_db(&db, &pts, &sha256_hex(fixture)).expect("persist");
        assert_eq!(rep.municipalities_touched, 2);
        assert_eq!(rep.indicators_upserted, 3);

        let sp_val = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-sp-sao-paulo' AND metric_key = 'populacao_quilombola'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(sp_val, 0);

        let prov_url = db
            .query_opt(
                "SELECT source_url FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_censo2022_extras'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(prov_url, IBGE_QUILOMBOLA_9578_URL);

        // Verifica is_truncated = true dinâmico e descarte seguro de NaN via checked_scale_metric_x10000
        let pts_with_nan = vec![
            ExtraMetricPoint {
                ibge7: String::from("2611606"),
                metric_key: "abastecimento_agua_rede_pct",
                value: 92.5,
                unit: "pct",
                source_name: "IBGE",
                source_url: IBGE_AGUA_6803_URL,
            },
            ExtraMetricPoint {
                ibge7: String::from("2611606"),
                metric_key: "coleta_lixo_pct",
                value: f64::NAN,
                unit: "pct",
                source_name: "IBGE",
                source_url: IBGE_LIXO_6892_URL,
            },
        ];
        let rep_trunc =
            persist_ibge_extras_points_with_trunc_db(&db, &pts_with_nan, "sha-trunc", true)
                .expect("persist trunc");
        assert_eq!(rep_trunc.indicators_upserted, 1);
        let is_trunc: i64 = db
            .query_opt(
                "SELECT is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_censo2022_extras'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(is_trunc, 1);
    }
}
