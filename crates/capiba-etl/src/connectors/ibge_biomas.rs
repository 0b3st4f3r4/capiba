#![forbid(unsafe_code)]

//! Conector Oficial IBGE Biomas Predominantes por Município 2024 (`parte5 §3.5 [P1]`, Eixo C).
//!
//! Baixa e cacheia `Bioma_Predominante_por_Municipio_2024.csv`, persiste o código ordinal
//! (`ScaleKind::Ordinal`: `1=Amazônia, 2=Caatinga, 3=Cerrado, 4=Mata Atlântica, 5=Pampa, 6=Pantanal`)
//! e eventual percentual de área como indicadores diagnósticos estritamente laterais em
//! `territory_indicators` (`checked_scale_metric_x10000`), além de registrar o nome exato do bioma
//! em `territory_data_provenance.detail` com `source_code = "ibge_biomas_2024"`, `axis_code = "C"`,
//! `payload_sha256` e `ProvenanceMeta`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, normalize_header_key, parse_br_float,
    parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};

pub const IBGE_BIOMAS_2024_URL: &str =
    "https://geoftp.ibge.gov.br/informacoes_ambientais/estudos_ambientais/biomas/documentos/Bioma_Predominante_por_Municipio_2024.csv";
pub const IBGE_BIOMAS_SOURCE_NAME: &str = "IBGE Biomas Municipais 2024";
pub const IBGE_BIOMAS_SOURCE_CODE: &str = "ibge_biomas_2024";
pub const IBGE_BIOMAS_REF_YEAR: i64 = 2024;

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, '2024', ?8)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = excluded.metric_value_x10000,
        unit = excluded.unit,
        source_url = excluded.source_url,
        is_provisional = 0,
        reference_period = '2024',
        updated_at = excluded.updated_at";

#[derive(Debug, Clone, PartialEq)]
pub struct IbgeBiomaRecord {
    pub ibge7: String,
    pub municipality_name: String,
    pub uf: String,
    pub biome_name: String,
    /// Código ordinal (`ScaleKind::Ordinal`: 1=Amazônia .. 6=Pantanal). Nunca agregar por média aritmética.
    pub biome_code: u8,
    pub area_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeBiomasSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub csv_rows_parsed: usize,
    pub municipalities_matched: usize,
    pub indicators_upserted: usize,
    pub area_pct_present: bool,
    pub detail: String,
}

/// Mapeia o nome oficial do bioma brasileiro para seu código ordinal `ScaleKind::Ordinal` (`1..=6`).
pub fn classify_ibge_biome(raw_name: &str) -> Option<(u8, &'static str)> {
    match normalize_pt_ascii(raw_name).as_str() {
        "amazonia" => Some((1, "Amazônia")),
        "caatinga" => Some((2, "Caatinga")),
        "cerrado" => Some((3, "Cerrado")),
        "mata atlantica" => Some((4, "Mata Atlântica")),
        "pampa" => Some((5, "Pampa")),
        "pantanal" => Some((6, "Pantanal")),
        _ => None,
    }
}

/// Faz parsing determinístico do CSV oficial IBGE (`Bioma_Predominante_por_Municipio_2024.csv`),
/// tolerando UTF-8 BOM, Windows-1252/Latin-1, CRLF, coluna opcional de percentual de área e
/// linhas finais de metadados/dicionário (`--------;...`, `CAMPO;DESCRIÇÃO`).
pub(crate) fn parse_ibge_biomas_csv(raw_bytes: &[u8]) -> Vec<IbgeBiomaRecord> {
    let mut raw_lines = raw_bytes.split(|&b| b == b'\n');
    let Some(header_bytes) = raw_lines.find(|line| !line.iter().all(|b| b.is_ascii_whitespace()))
    else {
        return Vec::new();
    };
    let header_decoded = decode_cp1252_line(header_bytes);
    let header_line = header_decoded.trim_start_matches('\u{feff}');
    let delim = detect_csv_delimiter(header_line);

    let headers: HashMap<String, usize> = parse_delimited_line(header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let Some(i_ibge) = find_col(&[
        "geocodigo",
        "codigo_ibge",
        "cod_ibge",
        "cd_mun",
        "ibge",
        "geocodigo_municipio",
    ]) else {
        return Vec::new();
    };
    let Some(i_biome) = find_col(&["bioma_predominante", "bioma", "nome_bioma"]) else {
        return Vec::new();
    };
    let i_name = find_col(&["nome_do_municipio", "nome_municipio", "municipio", "nm_mun"]);
    let i_uf = find_col(&["sigla_da_uf", "sigla_uf", "uf"]);
    let i_area_pct = find_col(&[
        "area_pct",
        "percentual_area",
        "perc_area",
        "area_percentual",
        "pct_area",
        "porcentagem",
        "percentual",
    ]);

    let mut by_ibge: BTreeMap<String, IbgeBiomaRecord> = BTreeMap::new();
    for line_bytes in raw_lines {
        let line = decode_cp1252_line(line_bytes);
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(&line, delim);
        let get = |idx: usize| cols.get(idx).map(|s| s.trim()).unwrap_or("");
        let ibge7 = digits_only(get(i_ibge));
        if ibge7.len() != 7 {
            continue;
        }
        let Some((biome_code, biome_name)) = classify_ibge_biome(get(i_biome)) else {
            continue;
        };
        let municipality_name = i_name.map(get).unwrap_or("").to_owned();
        let uf = i_uf.map(get).unwrap_or("").to_uppercase();
        let area_pct = i_area_pct
            .map(get)
            .map(|raw| raw.trim_end_matches('%'))
            .and_then(parse_br_float)
            .filter(|v| (0.0..=100.0).contains(v));

        by_ibge.insert(
            ibge7.clone(),
            IbgeBiomaRecord {
                ibge7,
                municipality_name,
                uf,
                biome_name: biome_name.to_owned(),
                biome_code,
                area_pct,
            },
        );
    }

    by_ibge.into_values().collect()
}

pub(crate) fn persist_ibge_biomas_records_db(
    db: &CivicSqlDb,
    records: &[IbgeBiomaRecord],
    uf_filter: Option<&str>,
    payload_sha256: &str,
    cache_path: Option<&Path>,
) -> StoreResult<IbgeBiomasSyncReport> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let mun_rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT ibge_code, id
             FROM territories
             WHERE level = 'municipality'
               AND ibge_code IS NOT NULL
               AND length(ibge_code) = 7
               AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT ibge_code, id
             FROM territories
             WHERE level = 'municipality'
               AND ibge_code IS NOT NULL
               AND length(ibge_code) = 7",
            &[],
        )?
    };
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let now = utc_now_iso();
    let mut matched = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut area_pct_present = false;

    db.in_transaction(|tx| {
        for rec in records {
            let Some(tid) = mun_by_ibge.get(&rec.ibge7) else {
                continue;
            };
            let Some(code_scaled) = checked_scale_metric_x10000(f64::from(rec.biome_code)) else {
                continue;
            };

            tx.execute(
                INDICATOR_UPSERT_SQL,
                &[
                    SqlParam::from(tid),
                    SqlParam::from("ibge_bioma_predominante_code"),
                    SqlParam::Int(code_scaled),
                    SqlParam::from("codigo_ordinal_1_6"),
                    SqlParam::Int(IBGE_BIOMAS_REF_YEAR),
                    SqlParam::from(IBGE_BIOMAS_SOURCE_NAME),
                    SqlParam::from(IBGE_BIOMAS_2024_URL),
                    SqlParam::from(&now),
                ],
            )?;
            indicators_upserted += 1;
            let mut mun_cnt = 1_i64;

            if let Some(pct) = rec.area_pct
                && let Some(pct_scaled) = checked_scale_metric_x10000(pct)
            {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("ibge_bioma_area_pct"),
                        SqlParam::Int(pct_scaled),
                        SqlParam::from("%"),
                        SqlParam::Int(IBGE_BIOMAS_REF_YEAR),
                        SqlParam::from(IBGE_BIOMAS_SOURCE_NAME),
                        SqlParam::from(IBGE_BIOMAS_2024_URL),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
                mun_cnt += 1;
                area_pct_present = true;
            }

            let detail = match rec.area_pct {
                Some(pct) => format!(
                    "Bioma predominante: {} (código ordinal {}/6, ScaleKind::Ordinal; área {:.2}%; IBGE 2024).",
                    rec.biome_name, rec.biome_code, pct
                ),
                None => format!(
                    "Bioma predominante: {} (código ordinal {}/6, ScaleKind::Ordinal; IBGE 2024).",
                    rec.biome_name, rec.biome_code
                ),
            };
            let meta = ProvenanceMeta {
                source_total_records: Some(mun_cnt),
                is_truncated: false,
                reference_period: Some("2024"),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                IBGE_BIOMAS_SOURCE_CODE,
                IBGE_BIOMAS_SOURCE_NAME,
                "ingested",
                Some(IBGE_BIOMAS_REF_YEAR),
                mun_cnt,
                Some(IBGE_BIOMAS_2024_URL),
                Some(payload_sha256),
                &detail,
                &now,
                &meta,
            )?;
            matched += 1;
        }
        Ok(())
    })?;

    Ok(IbgeBiomasSyncReport {
        status: if matched > 0 {
            String::from("ingested")
        } else {
            String::from("source_unavailable")
        },
        source_url: String::from(IBGE_BIOMAS_2024_URL),
        cache_path: cache_path.map(|p| p.display().to_string()),
        payload_sha256: Some(payload_sha256.to_owned()),
        csv_rows_parsed: records.len(),
        municipalities_matched: matched,
        indicators_upserted,
        area_pct_present,
        detail: format!(
            "IBGE Biomas Municipais 2024: {matched} municípios pareados ({indicators_upserted} indicadores em territory_indicators)."
        ),
    })
}

/// Sincroniza os biomas predominantes municipais (IBGE 2024) usando `raw_dir/ibge_biomas/` como cache.
pub(crate) async fn sync_ibge_biomas_with_cache_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeBiomasSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "ibge_biomas");
    let cache_path = cache_dir.join("Bioma_Predominante_por_Municipio_2024.csv");

    let has_cache = cache_path.exists()
        && std::fs::metadata(&cache_path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);

    let payload_sha256 = if has_cache {
        sha256_file(&cache_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao calcular SHA-256 do cache IBGE Biomas: {e}")))?
    } else if online {
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP IBGE Biomas: {e}")))?;
        let (_, sha) = stream_download_to_cache(&client, &[IBGE_BIOMAS_2024_URL], &cache_path)
            .await
            .map_err(|e| StoreError::BadRequest(format!("Erro ao baixar IBGE Biomas 2024: {e}")))?;
        sha
    } else {
        return Ok(IbgeBiomasSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(IBGE_BIOMAS_2024_URL),
            cache_path: Some(cache_path.display().to_string()),
            payload_sha256: None,
            csv_rows_parsed: 0,
            municipalities_matched: 0,
            indicators_upserted: 0,
            area_pct_present: false,
            detail: String::from(
                "Modo offline sem cache local data/raw/ibge_biomas/Bioma_Predominante_por_Municipio_2024.csv.",
            ),
        });
    };

    let raw_bytes = std::fs::read(&cache_path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao ler cache IBGE Biomas {}: {e}",
            cache_path.display()
        ))
    })?;
    let records = parse_ibge_biomas_csv(&raw_bytes);
    if records.is_empty() {
        return Err(StoreError::BadRequest(format!(
            "CSV IBGE Biomas {} não produziu registros válidos.",
            cache_path.display()
        )));
    }

    persist_ibge_biomas_records_db(db, &records, uf_filter, &payload_sha256, Some(&cache_path))
}

/// Sincroniza os biomas predominantes municipais do IBGE (2024) para `territory_indicators`
/// e `territory_data_provenance` (`data/raw/ibge_biomas/`).
pub async fn sync_ibge_biomas_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeBiomasSyncReport> {
    sync_ibge_biomas_with_cache_db(db, Path::new("data/raw"), uf_filter, online).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_REAL_CSV: &str = "\u{feff}Geocódigo;Nome do município;Sigla da UF;Bioma predominante\r\n\
1100015;Alta Floresta D'Oeste;RO;Amazônia\r\n\
2611606;Recife;PE;Mata Atlântica\r\n\
2611101;Petrolina;PE;Caatinga\r\n\
5300108;Brasília;DF;Cerrado\r\n\
4314902;Porto Alegre;RS;Pampa\r\n\
5003207;Corumbá;MS;Pantanal\r\n\
--------;--------;--------;--------\r\n\
CAMPO;DESCRIÇÃO;;\r\n\
Geocódigo;Geocódigo do município;;\r\n\
Referência;IBGE 2022;;\r\n";

    #[test]
    fn parses_real_ibge_biomas_csv_with_bom_crlf_and_metadata_footer() {
        let records = parse_ibge_biomas_csv(SAMPLE_REAL_CSV.as_bytes());
        assert_eq!(records.len(), 6);
        assert_eq!(records[0].ibge7, "1100015");
        assert_eq!(records[0].biome_code, 1);
        assert_eq!(records[0].biome_name, "Amazônia");
        assert_eq!(records[0].area_pct, None);

        let recife = records.iter().find(|r| r.ibge7 == "2611606").unwrap();
        assert_eq!(recife.biome_code, 4);
        assert_eq!(recife.biome_name, "Mata Atlântica");

        let petrolina = records.iter().find(|r| r.ibge7 == "2611101").unwrap();
        assert_eq!(petrolina.biome_code, 2);
        assert_eq!(petrolina.biome_name, "Caatinga");

        let bsb = records.iter().find(|r| r.ibge7 == "5300108").unwrap();
        assert_eq!(bsb.biome_code, 3);
        assert_eq!(bsb.biome_name, "Cerrado");

        let poa = records.iter().find(|r| r.ibge7 == "4314902").unwrap();
        assert_eq!(poa.biome_code, 5);
        assert_eq!(poa.biome_name, "Pampa");

        let corumba = records.iter().find(|r| r.ibge7 == "5003207").unwrap();
        assert_eq!(corumba.biome_code, 6);
        assert_eq!(corumba.biome_name, "Pantanal");
    }

    #[test]
    fn parses_latin1_and_optional_area_pct_column() {
        // "Amazônia" e "Mata Atlântica" codificados em Latin-1 (0xF4, 0xE2)
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Geocodigo;Nome do municipio;Sigla da UF;Bioma predominante;area_pct\r\n");
        raw.extend_from_slice(b"1100015;Alta Floresta;RO;Amaz\xF4nia;98,75%\r\n");
        raw.extend_from_slice(b"2611606;Recife;PE;Mata Atl\xE2ntica;100,0\r\n");

        let records = parse_ibge_biomas_csv(&raw);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].biome_code, 1);
        assert_eq!(records[0].biome_name, "Amazônia");
        assert_eq!(records[0].area_pct, Some(98.75));
        assert_eq!(records[1].biome_code, 4);
        assert_eq!(records[1].biome_name, "Mata Atlântica");
        assert_eq!(records[1].area_pct, Some(100.0));
    }

    #[tokio::test]
    async fn sync_ibge_biomas_persists_ordinal_code_and_provenance_detail() {
        let tmp = std::env::temp_dir().join(format!("capiba-biomas-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        let cache_dir = raw_dir.join("ibge_biomas");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        std::fs::write(
            cache_dir.join("Bioma_Predominante_por_Municipio_2024.csv"),
            SAMPLE_REAL_CSV.as_bytes(),
        )
        .expect("write csv cache");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let rep = sync_ibge_biomas_with_cache_db(&db, &raw_dir, Some("PE"), false)
            .await
            .expect("sync biomas");

        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.csv_rows_parsed, 6);
        assert_eq!(rep.municipalities_matched, 1); // Recife (PE) no fixture
        assert_eq!(rep.indicators_upserted, 1);
        assert!(!rep.area_pct_present);

        let ind = db
            .query_opt(
                "SELECT metric_value_x10000, unit, reference_year
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'ibge_bioma_predominante_code'",
                &[],
            )
            .expect("query ind")
            .expect("recife biome row");
        assert_eq!(ind.get_i64(0).unwrap(), 40_000); // 4 = Mata Atlântica
        assert_eq!(ind.get_string(1).unwrap(), "codigo_ordinal_1_6");
        assert_eq!(ind.get_i64(2).unwrap(), 2024);

        let prov = db
            .query_opt(
                "SELECT axis_code, status, detail, payload_sha256, reference_period, is_provisional
                 FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_biomas_2024'",
                &[],
            )
            .expect("query prov")
            .expect("recife prov row");
        assert_eq!(prov.get_string(0).unwrap(), "C");
        assert_eq!(prov.get_string(1).unwrap(), "ingested");
        assert!(prov.get_string(2).unwrap().contains("Mata Atlântica"));
        assert!(prov.get_opt_string(3).unwrap().is_some());
        assert_eq!(prov.get_opt_string(4).unwrap().as_deref(), Some("2024"));
        assert_eq!(prov.get_i64(5).unwrap(), 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
